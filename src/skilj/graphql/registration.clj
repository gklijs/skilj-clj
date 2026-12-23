(ns skilj.graphql.registration
  "skilj-graphql's type registration: `registerEventType` and
  `registerCommandType`, with skilj's checks in skilj's order
  (`register_event_type`/`register_command_type`) and its upserts. Blob
  fields and blind tag mappings, which skilj-clj doesn't maintain, are
  refused (`unsupported`). `registerProjection` writes a projection's
  registration as skilj does; folding a new sync projection over existing
  events needs its fold, so such a projection must be declared."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [next.jdbc :as jdbc]
            [skilj.access :as access]
            [skilj.db :as db]
            [skilj.graphql :as g]
            [skilj.graphql.resolvers :as r]
            [skilj.ids :as ids]
            [skilj.json :as json]
            [skilj.registry :as registry]
            [skilj.schema :as schema]))

(defn- ds [ctx] (get-in ctx [:engine :ds]))

(defn- fail [error] (throw (ex-info (name error) {:skilj/error error})))

(def ^:private reserved-schemas
  (delay (json/read-str (slurp (io/resource "skilj/reserved_event_types.json") :encoding "UTF-8"))))

;; --- skilj's validators, over a schema's top-level properties ------------------------

(defn- schema-map [text] (try (json/read-str text) (catch Exception _ nil)))

(defn- type-name [t]
  (cond (string? t) t
        (sequential? t) (first (filter #(and (string? %) (not= "null" %)) t))))

(defn- classify
  "skilj's `classify`: `{:scalar type}`, `:list` or nil (`FieldKind::Other`)."
  [field-schema definitions]
  (if-let [ref (when (map? field-schema) (get field-schema "$ref"))]
    (when (string? ref)
      (some-> (get definitions (last (str/split ref #"/"))) (classify definitions)))
    (let [t (when (map? field-schema) (type-name (get field-schema "type")))]
      (cond
        (#{"string" "integer" "number" "boolean"} t) {:scalar t}
        (= "array" t) (when (#{"string" "integer" "number" "boolean"}
                             (type-name (get-in field-schema ["items" "type"])))
                        :list)))))

(defn- field-kind
  "skilj's `resolve_field_kind`: the kind of a (possibly dotted) field, nil
  when it doesn't resolve to a scalar or a list of scalars."
  [parsed field]
  (let [properties (get parsed "properties")
        definitions (let [d (get parsed "definitions")] (when (map? d) d))]
    (when (map? properties)
      (let [[outer inner] (str/split field #"\." 2)
            resolved (if inner
                       (let [ref (get-in properties [outer "$ref"])]
                         (when (string? ref)
                           (get-in definitions [(last (str/split ref #"/")) "properties" inner])))
                       (get properties field))]
        (when resolved (classify resolved definitions))))))

(defn- has-properties? [parsed] (map? (get parsed "properties")))

(defn- valid-tag-mappings? [parsed mappings]
  (or (empty? mappings)
      (and (has-properties? parsed) (every? #(field-kind parsed (:field %)) mappings))))

(defn- valid-owner-tag-key? [mappings owner]
  (or (nil? owner) (some #(= owner (:key %)) mappings)))

(defn- valid-sensitive-fields? [parsed fields]
  (or (empty? fields)
      (and (has-properties? parsed)
           (every? (fn [{:keys [field subject-field]}]
                     (and (= "string" (:scalar (field-kind parsed field)))
                          (field-kind parsed subject-field)))
                   fields))))

(defn- valid-capability-name? [s]
  (boolean (and s (<= 1 (alength (.getBytes ^String s "UTF-8")) 64) (re-matches #"[a-z0-9_-]+" s))))

(defn- valid-private-fields? [parsed fields]
  (or (empty? fields)
      (and (has-properties? parsed)
           (every? (fn [{:keys [field kind capability addressee-field]}]
                     (and (field-kind parsed field)
                          (case kind
                            "own" (and (nil? capability) (nil? addressee-field))
                            "capability" (and (valid-capability-name? capability) (nil? addressee-field))
                            "addressed" (and (nil? capability) addressee-field
                                             (some? (field-kind parsed addressee-field))))))
                   fields))))

(defn- check-common!
  "skilj's `valid_schema`: JSON that compiles as a JSON Schema."
  [{:keys [schema-text parsed]}]
  (when-not (and parsed (schema/valid-schema? schema-text)) (fail :invalid-schema)))

(defn- check-fields!
  "The checks register_event_type and register_command_type share, from the
  tag mappings up to and including the overlaps."
  [{:keys [parsed tag-mappings owner-tag-key sensitive-fields private-fields blob-fields]}]
  (when-not (valid-tag-mappings? parsed tag-mappings) (fail :invalid-tag-mapping))
  (when-not (valid-owner-tag-key? tag-mappings owner-tag-key) (fail :invalid-owner-tag-key))
  (when-not (valid-sensitive-fields? parsed sensitive-fields) (fail :invalid-sensitive-field))
  (when (some #(= "secret" (:subject-key %)) sensitive-fields) (fail :subject-key-reserved))
  (when-not (valid-private-fields? parsed private-fields) (fail :invalid-private-field))
  (when (seq blob-fields)
    (throw (g/coded-error "unsupported" "skilj-clj doesn't register blob fields; register this type through skilj (Rust)")))
  (when (some #(and (not (:blind %)) (some (fn [s] (= (:field s) (:field %))) sensitive-fields)) tag-mappings)
    (fail :sensitive-field-tag-overlap))
  (when (or (some #(and (not (:blind %)) (some (fn [p] (= (:field p) (:field %))) private-fields)) tag-mappings)
            (some #(some (fn [p] (= (:field p) (:field %))) private-fields) sensitive-fields))
    (fail :private-field-overlap)))

(defn- check-blind! [mappings owner system-triggered?]
  (let [blind (filter :blind mappings)]
    (when-not (every? (fn [m] (and (not system-triggered?) (not= owner (:key m))
                                   (every? #(or (not= (:key %) (:key m)) (:blind %)) mappings)))
                      blind)
      (fail :invalid-blind-tag-mapping))
    (when (seq blind)
      (throw (g/coded-error "unsupported" "skilj-clj doesn't register blind tag mappings; register this type through skilj (Rust)")))))

(defn- check-evolution! [existing {:keys [schema-text tag-mappings]}]
  (when existing
    (when-not (schema/backwards-compatible? (:schema existing) schema-text) (fail :schema-incompatible))
    (let [old (json/read-str (:tag_mappings existing))]
      (when-not (every? (fn [m] (some #(= (get m "key") (:key %)) tag-mappings)) old)
        (fail :tag-mapping-key-dropped))
      (when-not (every? (fn [m] (every? #(= (boolean (get m "blind")) (boolean (:blind %)))
                                        (filter #(= (get m "key") (:key %)) tag-mappings)))
                        old)
        (fail :blind-tag-mismatch)))))

;; --- arguments ------------------------------------------------------------------------

(defn- declaration
  "The registration's arguments, as skilj-graphql parses them."
  [{:strs [schema tagMappings ownerTagKey sensitiveFields privateFields blobFields]}]
  {:schema-text schema
   :parsed (let [p (schema-map schema)] (when (map? p) p))
   :tag-mappings (mapv (fn [{:strs [key field blind]}] {:key key :field field :blind (boolean blind)}) tagMappings)
   :owner-tag-key ownerTagKey
   :sensitive-fields (mapv (fn [{:strs [field subjectKey subjectField]}]
                             {:field field :subject-key subjectKey :subject-field subjectField})
                           sensitiveFields)
   :private-fields (mapv (fn [{:strs [field kind capability addresseeField]}]
                           {:field field :kind (case (str kind) "CAPABILITY" "capability" "ADDRESSED" "addressed" "own")
                            :capability capability :addressee-field addresseeField})
                         privateFields)
   :blob-fields (vec blobFields)})

(defn- stored-json
  "The declaration's jsonb columns, as skilj serialises them."
  [{:keys [tag-mappings sensitive-fields private-fields]}]
  {:tag-mappings (json/write-str (mapv (fn [{:keys [key field blind]}] (cond-> {"key" key "field" field} blind (assoc "blind" true)))
                                      tag-mappings))
   :sensitive-fields (json/write-str (mapv (fn [{:keys [field subject-key subject-field]}]
                                             {"field" field "subject_key" subject-key "subject_field" subject-field})
                                           sensitive-fields))
   :private-fields (json/write-str (mapv (fn [{:keys [field kind capability addressee-field]}]
                                           {"field" field "kind" kind "capability" capability
                                            "addressee_field" addressee-field})
                                         private-fields))})

(defn- registrar!
  "The caller's unscoped admin grant in an active bounded context."
  [ctx context]
  (let [gr (r/admin-grant! ctx context)]
    (when (:scope gr) (fail :unscoped-admin-required))
    gr))

(defn- active-context! [ctx context]
  (let [bc (or (db/query-one (ds ctx) ["SELECT status FROM bounded_contexts WHERE name = ?" context])
               (throw (r/not-found "BoundedContext" context)))]
    bc))

(defn- notify-registration-changed! [ctx]
  (try (db/execute! (ds ctx) ["SELECT pg_notify('skilj_registration_changed', '')"]) (catch Exception _ nil)))

;; --- registerEventType ----------------------------------------------------------------

(def ^:private policies {"SKIP" "skip" "FIRE_ONCE" "fire_once" "REPLAY_BACKLOG" "replay_backlog"})

(defn register-event-type!
  "skilj's RegisterEventType for an unscoped admin of `boundedContext`, from
  registerEventType's arguments. Returns the EventType object."
  [ctx {:strs [boundedContext name externalCreationAllowed directCreationAllowed systemTriggeredAllowed
               eventReadAllowed systemTriggeredSchedule missedOccurrencePolicy] :as args}]
    (let [d (declaration args)
          bc (active-context! ctx boundedContext)
          s (db/schema-ident boundedContext)
          existing (db/query-one (ds ctx) [(str "SELECT schema, schema_version, tag_mappings::text AS tag_mappings,"
                                                " system_triggered_allowed FROM " s ".event_types WHERE name = ?") name])
          policy (some-> missedOccurrencePolicy str policies)]
      (when (not= "active" (:status bc)) (fail :bounded-context-archived))
      (check-common! d)
      (when-let [reserved (get @reserved-schemas name)]
        (when (not= reserved (:parsed d)) (fail :reserved-event-type-name)))
      (check-fields! d)
      (when (and systemTriggeredAllowed (or (nil? systemTriggeredSchedule) (nil? policy)))
        (fail :missing-schedule-or-policy))
      (check-blind! (:tag-mappings d) (:owner-tag-key d) systemTriggeredAllowed)
      (check-evolution! existing d)
      (let [{:keys [tag-mappings sensitive-fields private-fields]} (stored-json d)
            newly-scheduled (and systemTriggeredAllowed (not (:system_triggered_allowed existing)))
            version (cond (nil? existing) 1
                          (= (:schema existing) (:schema-text d)) (:schema_version existing)
                          :else (inc (:schema_version existing)))]
        (jdbc/with-transaction [tx (ds ctx)]
          (let [previous (:tag_mappings (db/query-one tx [(str "SELECT tag_mappings::text AS tag_mappings FROM " s
                                                               ".event_types WHERE name = ? FOR UPDATE") name]))]
            (db/execute! tx [(str "INSERT INTO " s ".event_types (name, schema, schema_version, tag_mappings,"
                                  " owner_tag_key, sensitive_fields, external_creation_allowed, direct_creation_allowed,"
                                  " system_triggered_allowed, system_triggered_schedule, missed_occurrence_policy,"
                                  " schedule_position, last_fired_at, event_read_allowed, private_fields, blob_fields)"
                                  " VALUES (?,?,?,?::jsonb,?,?::jsonb,?,?,?,?,?,?,NULL,?,?::jsonb,'[]'::jsonb)"
                                  " ON CONFLICT (name) DO UPDATE SET schema = EXCLUDED.schema,"
                                  " schema_version = EXCLUDED.schema_version, tag_mappings = EXCLUDED.tag_mappings,"
                                  " owner_tag_key = EXCLUDED.owner_tag_key, sensitive_fields = EXCLUDED.sensitive_fields,"
                                  " external_creation_allowed = EXCLUDED.external_creation_allowed,"
                                  " direct_creation_allowed = EXCLUDED.direct_creation_allowed,"
                                  " system_triggered_allowed = EXCLUDED.system_triggered_allowed,"
                                  " system_triggered_schedule = EXCLUDED.system_triggered_schedule,"
                                  " missed_occurrence_policy = EXCLUDED.missed_occurrence_policy,"
                                  " schedule_position = CASE WHEN EXCLUDED.system_triggered_allowed"
                                  " AND NOT " s ".event_types.system_triggered_allowed THEN EXCLUDED.schedule_position"
                                  " ELSE " s ".event_types.schedule_position END,"
                                  " event_read_allowed = EXCLUDED.event_read_allowed,"
                                  " private_fields = EXCLUDED.private_fields, blob_fields = EXCLUDED.blob_fields")
                             name (:schema-text d) version tag-mappings (:owner-tag-key d) sensitive-fields
                             (boolean externalCreationAllowed) (boolean directCreationAllowed)
                             (boolean systemTriggeredAllowed) systemTriggeredSchedule policy
                             (when newly-scheduled (ids/now)) (boolean eventReadAllowed) private-fields])
            (registry/rederive-tags! tx boundedContext "event_types" name (some-> previous json/read-str)
                                     (json/read-str tag-mappings) tag-mappings))))
      (notify-registration-changed! ctx)
      (r/event-type-object (r/event-type-row (ds ctx) boundedContext name))))

(r/resolve! "registerEventType"
  (fn [ctx {:strs [boundedContext] :as args} _]
    (registrar! ctx boundedContext)
    (register-event-type! ctx args)))

;; --- registerCommandType --------------------------------------------------------------

(defn register-command-type!
  "skilj's RegisterCommandType (and the approval policy registerCommandType
  sets) for an unscoped admin of `boundedContext`. Returns the CommandType
  object."
  [ctx {:strs [boundedContext name restTriggerAllowed requiresApproval approvalRole approvalDeadlineSeconds
               approvalAllowsSelfApproval] :as args}]
    (let [d (declaration args)
          bc (active-context! ctx boundedContext)
          s (db/schema-ident boundedContext)
          existing (db/query-one (ds ctx) [(str "SELECT schema, schema_version, tag_mappings::text AS tag_mappings FROM "
                                                s ".command_types WHERE name = ?") name])]
      (when (not= "active" (:status bc)) (fail :bounded-context-archived))
      (check-common! d)
      (check-fields! d)
      (check-blind! (:tag-mappings d) (:owner-tag-key d) false)
      (check-evolution! existing d)
      (let [{:keys [tag-mappings sensitive-fields private-fields]} (stored-json d)
            version (cond (nil? existing) 1
                          (= (:schema existing) (:schema-text d)) (:schema_version existing)
                          :else (inc (:schema_version existing)))]
        (jdbc/with-transaction [tx (ds ctx)]
          (let [previous (:tag_mappings (db/query-one tx [(str "SELECT tag_mappings::text AS tag_mappings FROM " s
                                                               ".command_types WHERE name = ? FOR UPDATE") name]))]
            (db/execute! tx [(str "INSERT INTO " s ".command_types (name, schema, schema_version, tag_mappings,"
                                  " owner_tag_key, sensitive_fields, rest_trigger_allowed, private_fields, blob_fields)"
                                  " VALUES (?,?,?,?::jsonb,?,?::jsonb,?,?::jsonb,'[]'::jsonb)"
                                  " ON CONFLICT (name) DO UPDATE SET schema = EXCLUDED.schema,"
                                  " schema_version = EXCLUDED.schema_version, tag_mappings = EXCLUDED.tag_mappings,"
                                  " owner_tag_key = EXCLUDED.owner_tag_key, sensitive_fields = EXCLUDED.sensitive_fields,"
                                  " rest_trigger_allowed = EXCLUDED.rest_trigger_allowed,"
                                  " private_fields = EXCLUDED.private_fields, blob_fields = EXCLUDED.blob_fields")
                             name (:schema-text d) version tag-mappings (:owner-tag-key d) sensitive-fields
                             (boolean restTriggerAllowed) private-fields])
            (registry/rederive-tags! tx boundedContext "command_types" name (some-> previous json/read-str)
                                     (json/read-str tag-mappings) tag-mappings)))
        (notify-registration-changed! ctx)
        (case requiresApproval
          true (do (when (and approvalDeadlineSeconds (<= approvalDeadlineSeconds 0))
                     (fail :invalid-approval-policy))
                   (db/execute! (ds ctx) [(str "INSERT INTO " s ".command_approval_policies (command_type_name,"
                                               " approver_role, deadline_seconds, allow_self_approval) VALUES (?,?,?,?)"
                                               " ON CONFLICT (command_type_name) DO UPDATE SET"
                                               " approver_role = EXCLUDED.approver_role,"
                                               " deadline_seconds = EXCLUDED.deadline_seconds,"
                                               " allow_self_approval = EXCLUDED.allow_self_approval")
                                          name approvalRole approvalDeadlineSeconds (boolean approvalAllowsSelfApproval)]))
          false (db/execute! (ds ctx) [(str "DELETE FROM " s ".command_approval_policies WHERE command_type_name = ?") name])
          nil))
      (r/command-type-object ctx boundedContext (r/command-type-row (ds ctx) boundedContext name))))

(r/resolve! "registerCommandType"
  (fn [ctx {:strs [boundedContext] :as args} _]
    (registrar! ctx boundedContext)
    (register-command-type! ctx args)))

(defn- write-projection!
  "skilj's `upsert_projection_in_tx`: the live row and its consumed types."
  [tx context {:keys [name schema schema-version sync caught-up-to requires-capability owner-tag-key consumes]}]
  (let [s (db/schema-ident context)]
    (db/execute! tx [(str "INSERT INTO " s ".projections (name, schema, schema_version, sync, caught_up_to,"
                          " requires_capability, owner_tag_key) VALUES (?,?,?,?,?,?,?) ON CONFLICT (name) DO UPDATE SET"
                          " schema = EXCLUDED.schema, schema_version = EXCLUDED.schema_version, sync = EXCLUDED.sync,"
                          " caught_up_to = EXCLUDED.caught_up_to, requires_capability = EXCLUDED.requires_capability,"
                          " owner_tag_key = EXCLUDED.owner_tag_key")
                     name schema schema-version sync caught-up-to requires-capability owner-tag-key])
    (db/execute! tx [(str "DELETE FROM " s ".projection_consumed_event_types WHERE projection_name = ?") name])
    (doseq [t consumes]
      (db/execute! tx [(str "INSERT INTO " s ".projection_consumed_event_types (projection_name, event_type_name)"
                            " VALUES (?, ?)") name t]))))

(defn- has-events? [ds context t]
  (some? (db/query-one ds [(str "SELECT 1 FROM " (db/schema-ident context) ".events WHERE event_type_name = ? LIMIT 1") t])))

(defn register-projection!
  "skilj's RegisterProjection over GraphQL - its checks, its three outcomes
  and their writes. A new sync projection whose consumed types have events
  is folded over them, which needs the projection's fold: it must be
  declared in this engine. Returns the ProjectionRegistrationResult."
  [ctx context {:strs [name schema consumedEventTypes sync ownerTagKey requiresCapability] :as args}]
  (let [_ (when-let [d (first (filter #(> (get (frequencies consumedEventTypes) %) 1) consumedEventTypes))]
            (throw (ex-info "duplicate" {:skilj/error :duplicate-consumed-event-type "0" d})))
        _ (doseq [t consumedEventTypes]
            (when-not (r/event-type-row (ds ctx) context t) (throw (r/not-found "EventType" t))))
        bc (active-context! ctx context)
        s (db/schema-ident context)
        existing (r/projection-row (ds ctx) context name)
        existing-consumes (set (map :event_type_name (db/query (ds ctx) [(str "SELECT event_type_name FROM " s
                                                                               ".projection_consumed_event_types WHERE projection_name = ?") name])))
        consumes (vec consumedEventTypes)
        sync (boolean sync)]
    (when (not= "active" (:status bc)) (fail :bounded-context-archived))
    (when-not (schema/valid-schema? schema) (fail :invalid-schema))
    (when (and requiresCapability (not (valid-capability-name? requiresCapability)))
      (fail :invalid-capability-name))
    (let [result
          (if (nil? existing)
            (let [history? (and sync (some #(has-events? (ds ctx) context %) consumes))
                  declared (r/declared-projection ctx context name)]
              (when (and history? (not declared))
                (throw (g/coded-error "unsupported"
                                      (str "a new sync projection over events needs its fold; declare " name
                                           " in the application's bounded context"))))
              (jdbc/with-transaction [tx (ds ctx)]
                (let [hi (:next_value (db/query-one tx [(str "SELECT next_value FROM " s ".sequence FOR UPDATE")]))
                      folded? (and sync history?)]
                  (write-projection! tx context {:name name :schema schema :schema-version 1 :sync sync
                                                 :caught-up-to (when folded? hi) :requires-capability requiresCapability
                                                 :owner-tag-key ownerTagKey :consumes consumes})
                  (when folded?
                    ((requiring-resolve 'skilj.projections/fold-history!) tx context
                     (assoc declared :consumes (set consumes)) -1 hi))))
              {"outcome" "CREATED"})
            (do
              (when-not (schema/backwards-compatible? (:schema existing) schema) (fail :schema-incompatible))
              (let [schema-changed (not= schema (:schema existing))
                    changed (into (remove existing-consumes consumes) (remove (set consumes) existing-consumes))
                    rebuild? (or schema-changed (some #(has-events? (ds ctx) context %) changed)
                                 (and (not (:sync existing)) sync))
                    version (cond-> (:schema_version existing) schema-changed inc)]
                (if-not rebuild?
                  (do (jdbc/with-transaction [tx (ds ctx)]
                        (write-projection! tx context {:name name :schema (:schema existing) :schema-version version
                                                       :sync sync :caught-up-to (:caught_up_to existing)
                                                       :requires-capability requiresCapability
                                                       :owner-tag-key (if (::keep-owner args)
                                                                        (:owner_tag_key existing)
                                                                        ownerTagKey)
                                                       :consumes consumes}))
                      {"outcome" "RECONCILED_TRIVIALLY"})
                  (do (db/execute! (ds ctx) [(str "UPDATE " s ".projections SET requires_capability = ? WHERE name = ?")
                                             requiresCapability name])
                      (jdbc/with-transaction [tx (ds ctx)]
                        (db/query-one tx [(str "SELECT 1 FROM " s ".sequence FOR UPDATE")])
                        ((requiring-resolve 'skilj.projections/upsert-rebuild!)
                         tx context name "pending" {:schema schema :schema-version version :sync sync :consumes consumes}))
                      {"outcome" "REBUILD_STAGED"})))))]
      ;; registerProjection sets the owner tag key; a template's copy leaves
      ;; an existing projection's as it is.
      (when-not (::keep-owner args)
        (db/execute! (ds ctx) [(str "UPDATE " s ".projections SET owner_tag_key = ? WHERE name = ?") ownerTagKey name]))
      (notify-registration-changed! ctx)
      (case (get result "outcome")
        "REBUILD_STAGED" {"outcome" "REBUILD_STAGED" "projection" nil
                          "rebuild" (r/rebuild-object (ds ctx) context name "pending")}
        (assoc result "projection" (r/projection-object (ds ctx) context (r/projection-row (ds ctx) context name))
                      "rebuild" nil)))))

(r/resolve! "registerProjection"
  (fn [ctx {:strs [boundedContext] :as args} _]
    (registrar! ctx boundedContext)
    (register-projection! ctx boundedContext args)))
