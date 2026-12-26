(ns skilj.graphql.resolvers
  "skilj-graphql's root fields, resolved by skilj-clj. Each answers as skilj's
  resolver does: the same checks, in the same order, the same objects."
  (:require [clojure.string :as str]
            [skilj.access :as access]
            [skilj.blind :as blind]
            [skilj.db :as db]
            [skilj.graphql :as g]
            [skilj.graphql.federation :as federation]
            [skilj.ids :as ids]
            [next.jdbc :as jdbc]
            [skilj.json :as json]
            [skilj.payload-limits :as pl]
            [skilj.reads :as reads]
            [skilj.timestamp :as ts]))

(defn caller! [{:keys [caller]}]
  (or caller (throw (g/coded-error "unauthenticated"
                                   (str "this mutation needs a caller identity - present a bearer JWT that resolves to an "
                                        "active Role")))))

(defn- superadmin! [ctx]
  (doto (caller! ctx) access/require-superadmin!))

(defn- ds [ctx] (get-in ctx [:engine :ds]))

(defn rfc3339
  "skilj's `wire_time::rfc3339`: UTC with +00:00, the fraction in groups of
  three digits."
  [^java.time.Instant t]
  (when t
    (let [odt (java.time.OffsetDateTime/ofInstant t java.time.ZoneOffset/UTC)
          nanos (.getNano odt)
          fraction (cond (zero? nanos) ""
                         (zero? (mod nanos 1000000)) (format ".%03d" (quot nanos 1000000))
                         (zero? (mod nanos 1000)) (format ".%06d" (quot nanos 1000))
                         :else (format ".%09d" nanos))]
      (format "%04d-%02d-%02dT%02d:%02d:%02d%s+00:00" (.getYear odt) (.getMonthValue odt) (.getDayOfMonth odt)
              (.getHour odt) (.getMinute odt) (.getSecond odt) fraction))))

(defn parse-rfc3339
  "skilj-graphql's `parse_rfc3339`: an RFC 3339 timestamp, or the error it
  answers with."
  [s]
  (try (ts/parse s)
       (catch clojure.lang.ExceptionInfo e
         (throw (g/uncoded-error (str "not a valid RFC3339 timestamp: " (.getMessage e)))))))

(defn cursor
  "skilj's `<microseconds>:<id>` cursor of a row created at `at`."
  [^java.time.Instant at id]
  (str (+ (* (.getEpochSecond at) 1000000) (quot (.getNano at) 1000)) ":" id))

(defn decode-cursor
  "A `<microseconds>:<id>` cursor as `[OffsetDateTime id]`, nil when it
  isn't one (or its instant is out of jiff's range)."
  [^String raw]
  (when-let [[_ micros id] (re-matches #"(?s)([^:]*):(.*)" raw)]
    (when-let [m (try (Long/parseLong micros) (catch Exception _ nil))]
      (let [i (java.time.Instant/ofEpochSecond (Math/floorDiv (long m) 1000000) (* 1000 (Math/floorMod (long m) 1000000)))]
        (when (<= -377705116800 (.getEpochSecond i) 253402300799)
          [(java.time.OffsetDateTime/ofInstant i java.time.ZoneOffset/UTC) id])))))

(defn declared-context
  "The engine's declaration that dispatches `context`: its own, or - for a
  tenant created from a template - its template's, as skilj dispatches a
  tenant's commands and projections to its template's code."
  [ctx context]
  (let [contexts (get-in ctx [:engine :contexts])]
    (or (get contexts context)
        (some->> (db/query-one (get-in ctx [:engine :ds]) ["SELECT dispatch_template FROM bounded_contexts WHERE name = ?" context])
                 :dispatch_template
                 (get contexts)))))

(defn role-object [r]
  {"id" (:id r) "externalSubject" (:external-subject r) "name" (:name r) "superadmin" (:superadmin r)
   "status" (str/upper-case (name (:status r))) "createdAt" (rfc3339 (:created-at r))
   "revokedAt" (rfc3339 (:revoked-at r)) "identitySubjectKey" (:identity-subject-key r)})

(defn resolve! [field f] (swap! g/resolvers assoc field f))

(resolve! "createSuperadmin"
          (fn [ctx {:strs [bootstrapSecret name externalSubject]} _]
            (let [r (access/create-superadmin! (ds ctx) (get-in ctx [:engine :bootstrap]) bootstrapSecret name
                                               externalSubject (get-in ctx [:engine :identity-provider :identity-subject-key]))]
              {"id" (:id r) "name" (:name r) "externalSubject" (:external-subject r)})))

(resolve! "epoch" (fn [ctx _ _] (caller! ctx) (reads/current-epoch (ds ctx))))

;; --- shared ------------------------------------------------------------------------

(defn not-found
  "skilj-graphql's `not_found`: code `<Entity>_not_found`."
  [entity key]
  (g/coded-error (str entity "_not_found") (str "no " entity " matches " (json/write-ordered (str key)))))

(defn grant-not-active []
  (g/coded-error "grant_not_active" "this RoleAccessMapping is not active"))

(defn admin-grant!
  "skilj-graphql's `require_admin_mapping`: the caller's active admin grant
  in the bounded context."
  [ctx context]
  (let [caller (caller! ctx)
        gr (access/grant (ds ctx) (:id caller) context)]
    (if (and gr (= :admin (:level gr))) gr (throw (grant-not-active)))))

(defn read-grant-of
  "The caller's active grant in the bounded context as it stands now, or
  nil."
  [ctx context]
  (when-let [id (:id (:caller ctx))] (access/grant (ds ctx) id context)))

(defn read-grant!
  "skilj-graphql's `require_read_mapping`: the caller's active grant in the
  bounded context, at any level."
  [ctx context]
  (let [caller (caller! ctx)]
    (or (access/grant (ds ctx) (:id caller) context) (throw (grant-not-active)))))

(defn upper [k] (some-> k name (str/replace "-" "_") str/upper-case))

(defn mapping-object [ds-or-conn g]
  {"role" (role-object (access/role ds-or-conn (:role-id g)))
   "level" (upper (:level g)) "canReadSensitive" (boolean (:can-read-sensitive g)) "scope" (:scope g)
   "capabilities" (vec (sort (:capabilities g))) "delegable" (vec (sort (:delegable g)))
   "status" (upper (:status g))})

(defn context-object [ds name]
  (when-let [row (db/query-one ds ["SELECT name, status, created_at, created_by_kind, created_by_role_id
                                    FROM bounded_contexts WHERE name = ?" name])]
    {"name" (:name row) "status" (str/upper-case (:status row))
     "createdAt" (rfc3339 (db/->instant (:created_at row)))
     "createdBy" {"kind" (str/upper-case (:created_by_kind row))
                  "role" (some->> (:created_by_role_id row) (access/role ds) role-object)}
     "accessMappings" (mapv (partial mapping-object ds)
                            (map #(access/grant ds (:role_id %) name)
                                 (db/query ds ["SELECT m.role_id FROM role_access_mappings m JOIN roles r ON r.id = m.role_id
                                                WHERE m.bounded_context = ? AND m.status = 'active' AND r.status = 'active'
                                                ORDER BY m.id" name])))}))

(defn- json-list [s] (or (some-> s json/read-str) []))

(defn tag-mapping-objects [text]
  (mapv (fn [m] {"key" (get m "key") "field" (get m "field") "blind" (boolean (get m "blind"))}) (json-list text)))

(defn sensitive-field-objects [text]
  (mapv (fn [m] {"field" (get m "field") "subjectKey" (get m "subject_key") "subjectField" (get m "subject_field")})
        (json-list text)))

(defn blob-field-objects [text]
  (mapv (fn [m] {"field" (get m "field") "subjectKey" (get m "subject_key") "subjectField" (get m "subject_field")})
        (json-list text)))

(defn private-field-objects [text]
  (mapv (fn [m] {"field" (get m "field") "kind" (str/upper-case (str (get m "kind")))
                 "capability" (get m "capability") "addresseeField" (get m "addressee_field")})
        (json-list text)))

(def ^:private event-type-columns
  "name, schema, schema_version, tag_mappings::text AS tag_mappings, owner_tag_key,
   sensitive_fields::text AS sensitive_fields, blob_fields::text AS blob_fields, private_fields::text AS private_fields,
   external_creation_allowed, direct_creation_allowed, system_triggered_allowed, system_triggered_schedule,
   missed_occurrence_policy, schedule_position, last_fired_at, event_read_allowed")

(defn event-type-object [row]
  (when row
    {"name" (:name row) "schema" (:schema row) "schemaVersion" (:schema_version row)
     "tagMappings" (tag-mapping-objects (:tag_mappings row)) "ownerTagKey" (:owner_tag_key row)
     "sensitiveFields" (sensitive-field-objects (:sensitive_fields row))
     "blobFields" (blob-field-objects (:blob_fields row))
     "externalCreationAllowed" (:external_creation_allowed row) "directCreationAllowed" (:direct_creation_allowed row)
     "systemTriggeredAllowed" (:system_triggered_allowed row) "systemTriggeredSchedule" (:system_triggered_schedule row)
     "missedOccurrencePolicy" (some-> (:missed_occurrence_policy row) str/upper-case)
     "schedulePosition" (rfc3339 (some-> (:schedule_position row) db/->instant))
     "lastFiredAt" (rfc3339 (some-> (:last_fired_at row) db/->instant))
     "eventReadAllowed" (:event_read_allowed row)
     "privateFields" (private-field-objects (:private_fields row))}))

(defn event-type-row [ds context name]
  (db/query-one ds [(str "SELECT " event-type-columns " FROM " (db/schema-ident context) ".event_types WHERE name = ?") name]))

(defn command-type-object [ctx context row]
  (when row
    (let [definition (some #(when (= (:name row) (:name %)) %) (:command-types (declared-context ctx context)))
          policy (db/query-one (ds ctx) [(str "SELECT * FROM " (db/schema-ident context)
                                              ".command_approval_policies WHERE command_type_name = ?") (:name row)])]
      {"name" (:name row) "schema" (:schema row) "schemaVersion" (:schema_version row)
       "tagMappings" (tag-mapping-objects (:tag_mappings row)) "ownerTagKey" (:owner_tag_key row)
       "sensitiveFields" (sensitive-field-objects (:sensitive_fields row))
       "blobFields" (blob-field-objects (:blob_fields row))
       "restTriggerAllowed" (:rest_trigger_allowed row)
       "privateFields" (private-field-objects (:private_fields row))
       "consistencyQuery" (mapv (fn [{:keys [event-types tag-mappings latest snapshot]}]
                                  {"eventTypes" (vec event-types)
                                   "tagMappings" (mapv (fn [{:keys [key field blind]}] {"key" key "field" field "blind" (boolean blind)})
                                                       tag-mappings)
                                   "latest" latest "snapshot" snapshot})
                                (:consistency-query definition))
       "requiresApproval" (some? policy)
       "approvalPolicy" (when policy {"approverRole" (:approver_role policy) "deadlineSeconds" (:deadline_seconds policy)
                                      "allowsSelfApproval" (:allow_self_approval policy)})})))

(defn command-type-row [ds context name]
  (db/query-one ds [(str "SELECT name, schema, schema_version, tag_mappings::text AS tag_mappings, owner_tag_key,
                          sensitive_fields::text AS sensitive_fields, blob_fields::text AS blob_fields,
                          private_fields::text AS private_fields, rest_trigger_allowed FROM "
                         (db/schema-ident context) ".command_types WHERE name = ?") name]))

;; --- access management -------------------------------------------------------------

(defn- role! [ctx role-id] (or (access/role (ds ctx) role-id) (throw (not-found "Role" role-id))))

(resolve! "createRole"
          (fn [ctx {:strs [name superadmin externalSubject identitySubjectKey]} _]
            (let [caller (superadmin! ctx)]
              (role-object (access/create-role! (ds ctx) caller
                                                {:name name :superadmin superadmin :external-subject externalSubject
                                                 :identity-subject-key (or identitySubjectKey
                                                                           (get-in ctx [:engine :identity-provider :identity-subject-key]))})))))

(resolve! "setRoleIdentitySubjectKey"
          (fn [ctx {:strs [roleId identitySubjectKey]} _]
            (let [caller (superadmin! ctx)]
              (role! ctx roleId)
              (role-object (db/query-one (ds ctx) ["UPDATE roles SET identity_subject_key = ? WHERE id = ? RETURNING *"
                                                   identitySubjectKey roleId])
                           ))))

(resolve! "revokeRole"
          (fn [ctx {:strs [roleId]} _]
            (let [caller (superadmin! ctx)]
              (role! ctx roleId)
              (let [revoked-contexts (map :bounded_context (db/query (ds ctx) ["SELECT bounded_context FROM role_access_mappings
                                                                                WHERE role_id = ? AND status = 'active'
                                                                                ORDER BY bounded_context" roleId]))
                    r (access/revoke-role! (ds ctx) caller roleId)]
                (db/query-one (ds ctx) ["SELECT pg_notify('skilj_role_revocations', ?) AS n"
                                        (json/write-str {"role_id" roleId "origin_instance_id" (get-in ctx [:engine :instance-id])})])
                (doseq [c revoked-contexts]
                  (db/query-one (ds ctx) ["SELECT pg_notify('skilj_revocations', ?) AS n"
                                          (json/write-str {"role_id" roleId "bounded_context" c
                                                           "origin_instance_id" (get-in ctx [:engine :instance-id])})]))
                (role-object r)))))

(resolve! "grantRoleAccessMapping"
          (fn [ctx {:strs [roleId boundedContext level canReadSensitive scope]} _]
            (let [caller (superadmin! ctx)]
              (role! ctx roleId)
              (when-not (db/query-one (ds ctx) ["SELECT 1 FROM bounded_contexts WHERE name = ?" boundedContext])
                (throw (not-found "BoundedContext" boundedContext)))
              (mapping-object (ds ctx) (access/grant! (ds ctx) caller roleId boundedContext
                                                      {:level (keyword (str/lower-case level))
                                                       :can-read-sensitive canReadSensitive :scope scope})))))

(resolve! "revokeRoleAccessMapping"
          (fn [ctx {:strs [roleId boundedContext]} _]
            (let [caller (superadmin! ctx)]
              (when-not (access/grant (ds ctx) roleId boundedContext)
                (throw (not-found "RoleAccessMapping" (str roleId "/" boundedContext))))
              (let [g (access/revoke-grant! (ds ctx) caller roleId boundedContext)]
                (db/query-one (ds ctx) ["SELECT pg_notify('skilj_revocations', ?) AS n"
                                        (json/write-str {"role_id" roleId "bounded_context" boundedContext
                                                         "origin_instance_id" (get-in ctx [:engine :instance-id])})])
                (mapping-object (ds ctx) g)))))

(defn- capability-actor [ctx caller context]
  (if (and (:superadmin caller) (= :active (:status caller)))
    {:superadmin caller}
    {:admin (admin-grant! ctx context)}))

(defn- change-capability [grant?]
  (fn [ctx {:strs [roleId boundedContext capability]} _]
    (let [caller (caller! ctx)
          actor (capability-actor ctx caller boundedContext)]
      (when-not (access/grant (ds ctx) roleId boundedContext)
        (throw (not-found "RoleAccessMapping" (str roleId "/" boundedContext))))
      (mapping-object (ds ctx) ((if grant? access/grant-capability! access/revoke-capability!)
                                (ds ctx) actor roleId boundedContext capability)))))

(resolve! "grantCapability" (change-capability true))
(resolve! "revokeCapability" (change-capability false))

(resolve! "setDelegableCapabilities"
          (fn [ctx {:strs [roleId boundedContext delegable]} _]
            (let [caller (superadmin! ctx)]
              (when-not (access/grant (ds ctx) roleId boundedContext)
                (throw (not-found "RoleAccessMapping" (str roleId "/" boundedContext))))
              (mapping-object (ds ctx) (access/set-delegable! (ds ctx) caller roleId boundedContext delegable)))))

(resolve! "capabilityDelegation"
          (fn [ctx {:strs [boundedContext]} _]
            (let [admin (admin-grant! ctx boundedContext)]
              {"delegable" (vec (sort (:delegable admin)))
               "grants" (mapv (fn [{:keys [role_id]}]
                                (let [gr (access/grant (ds ctx) role_id boundedContext)]
                                  {"roleId" role_id "roleName" (:name (access/role (ds ctx) role_id))
                                   "capabilities" (vec (sort (:capabilities gr)))}))
                              (db/query (ds ctx) ["SELECT m.role_id FROM role_access_mappings m JOIN roles r ON r.id = m.role_id
                                                   WHERE m.bounded_context = ? AND m.status = 'active' AND r.status = 'active'
                                                   ORDER BY m.id" boundedContext]))})))

(resolve! "capabilityHistory"
          (fn [ctx {:strs [roleId boundedContext asOf]} _]
            (superadmin! ctx)
            (let [as-of (if asOf (parse-rfc3339 asOf) (java.time.Instant/now))
                  events (db/query (ds ctx) ["SELECT event_type_name, payload, metadata_created_at FROM bc_admin.events
                                              WHERE tags @> jsonb_build_array(jsonb_build_object('key', 'role', 'value', ?::text),
                                                                              jsonb_build_object('key', 'bounded_context', 'value', ?::text))
                                              AND event_type_name NOT IN ('PrivateFieldAccessGranted', 'PrivateFieldAccessRevoked')
                                              ORDER BY sequence" roleId boundedContext])
                  empty-state {"known" false "held" false "level" nil "canReadSensitive" false "scope" nil
                               "capabilities" (sorted-set) "delegable" (sorted-set)}
                  state (reduce (fn [s {:keys [event_type_name payload metadata_created_at]}]
                                  (if (.isAfter ^java.time.Instant (db/->instant metadata_created_at) as-of)
                                    s
                                    (let [p (json/read-str payload) s (assoc s "known" true)
                                          strs #(into (sorted-set) (filter string? (get p %)))]
                                      (case event_type_name
                                        ("AccessGranted" "AccessBaselined")
                                        (assoc s "held" true "level" (get p "level") "canReadSensitive" (boolean (get p "can_read_sensitive"))
                                               "scope" (get p "scope") "capabilities" (strs "capabilities") "delegable" (strs "delegable"))
                                        "AccessRevoked" (assoc empty-state "known" true)
                                        "CapabilityGranted" (update s "capabilities" conj (get p "capability"))
                                        "CapabilityRevoked" (update s "capabilities" disj (get p "capability"))
                                        "DelegableCapabilitiesSet" (assoc s "delegable" (strs "delegable"))
                                        s))))
                                empty-state events)]
              (-> state (update "capabilities" vec) (update "delegable" vec)))))

;; --- bounded contexts ---------------------------------------------------------------

(resolve! "boundedContexts"
          (fn [ctx _ _]
            (superadmin! ctx)
            ;; Sorted by name, as skilj sorts them.
            (mapv #(context-object (ds ctx) %) (sort (map :name (db/query (ds ctx) ["SELECT name FROM bounded_contexts"]))))))

(resolve! "addBoundedContext"
          (fn [ctx {:strs [name]} _]
            (let [caller (superadmin! ctx)]
              (when (db/query-one (ds ctx) ["SELECT 1 FROM bounded_contexts WHERE name = ?" name])
                (throw (ex-info "taken" {:skilj/error :bounded-context-name-taken})))
              (when-not (db/valid-context-name? name)
                (throw (ex-info "invalid" {:skilj/error :invalid-bounded-context-name})))
              ((requiring-resolve 'skilj.context/ensure-context!) (ds ctx) name (:id caller))
              (context-object (ds ctx) name))))

(resolve! "archiveBoundedContext"
          (fn [ctx {:strs [name]} _]
            (let [caller (caller! ctx)
                  gr (or (access/grant (ds ctx) (:id caller) name) (throw (grant-not-active)))
                  bc (or (db/query-one (ds ctx) ["SELECT status FROM bounded_contexts WHERE name = ?" name])
                         (throw (not-found "BoundedContext" name)))]
              (cond
                (not= :admin (:level gr)) (throw (ex-info "level" {:skilj/error :insufficient-access-level}))
                (:scope gr) (throw (ex-info "scope" {:skilj/error :unscoped-admin-required}))
                (not= "active" (:status bc)) (throw (ex-info "archived" {:skilj/error :bounded-context-archived}))
                (= access/admin-context name) (throw (ex-info "admin" {:skilj/error :cannot-archive-admin-context})))
              (db/execute! (ds ctx) ["UPDATE bounded_contexts SET status = 'archived' WHERE name = ?" name])
              (context-object (ds ctx) name))))

;; --- tokens -------------------------------------------------------------------------

(defn token-object
  "An access token as its GraphQL type shows it (`__typename` for the
  AccessToken union)."
  [ctx {:keys [id secret kind status created-at revoked-at scope bounded-context event-type command-type] :as t}]
  (merge {"__typename" ({:external-event "ExternalEventToken" :direct-creation "DirectCreationToken"
                         :event-read "EventReadToken" :command "CommandToken"} kind)
          "id" id "secret" secret "status" (upper status) "createdAt" (rfc3339 created-at)
          "revokedAt" (rfc3339 revoked-at) "scope" scope}
         (if (= :command kind)
           {"commandType" (command-type-object ctx bounded-context (command-type-row (ds ctx) bounded-context command-type))}
           {"eventType" (event-type-object (event-type-row (ds ctx) bounded-context event-type))})
         (when (= :event-read kind)
           {"startFrom" (upper (:start-from t)) "startAtSequence" (:start-at-sequence t)
            "startAtTime" (rfc3339 (:start-at-time t))})))

(defn- minted-scope [grant requested]
  (let [own (:scope grant)]
    (cond (nil? own) requested
          (nil? requested) own
          (= own requested) requested
          :else (throw (ex-info "beyond" {:skilj/error :token-scope-beyond-grant})))))

(defn- create-token [kind type-arg type-label]
  (fn [ctx {:strs [boundedContext scope startFrom startAtSequence startAtTime] :as args} _]
    (let [gr (admin-grant! ctx boundedContext)
          type-name (get args type-arg)
          row (if (= :command kind) (command-type-row (ds ctx) boundedContext type-name)
                  (event-type-row (ds ctx) boundedContext type-name))
          _ (when-not row (throw (not-found type-label type-name)))
          scope (minted-scope gr scope)
          t ((requiring-resolve 'skilj.tokens/create!)
             (ds ctx) boundedContext kind type-name
             (cond-> {:scope scope}
               (= :event-read kind) (assoc :start-from (some-> startFrom str/lower-case (str/replace "_" "-") keyword)
                                           :start-at-sequence startAtSequence
                                           :start-at-time (some-> startAtTime parse-rfc3339))))]
      (token-object ctx t))))

(resolve! "createExternalEventToken" (create-token :external-event "eventTypeName" "EventType"))
(resolve! "createDirectCreationToken" (create-token :direct-creation "eventTypeName" "EventType"))
(resolve! "createEventReadToken" (create-token :event-read "eventTypeName" "EventType"))
(resolve! "createCommandToken" (create-token :command "commandTypeName" "CommandType"))

(resolve! "revokeToken"
          (fn [ctx {:strs [tokenId]} _]
            (caller! ctx)
            (let [t (or ((requiring-resolve 'skilj.tokens/token) (ds ctx) tokenId) (throw (grant-not-active)))
                  gr (admin-grant! ctx (:bounded-context t))]
              (when (and (:scope gr) (not= (:scope gr) (:scope t)))
                (throw (ex-info "beyond" {:skilj/error :token-scope-beyond-grant})))
              (when-not (= :active (:status t)) (throw (ex-info "inactive" {:skilj/error :token-not-active})))
              ;; skilj answers with the token as stored: its secret is the hash.
              (token-object ctx (assoc ((requiring-resolve 'skilj.tokens/revoke!) (ds ctx) tokenId)
                                       :secret (:secret (db/query-one (ds ctx) [(str "SELECT secret FROM "
                                                                                     (db/schema-ident (:bounded-context t))
                                                                                     ".access_tokens WHERE id = ?") tokenId])))))))

;; --- registrations ------------------------------------------------------------------

(resolve! "eventTypes"
          (fn [ctx {:strs [boundedContext]} _]
            (admin-grant! ctx boundedContext)
            (mapv event-type-object (db/query (ds ctx) [(str "SELECT " event-type-columns " FROM "
                                                             (db/schema-ident boundedContext) ".event_types ORDER BY name")]))))

(resolve! "scheduledEventTypes"
          (fn [ctx {:strs [boundedContext]} _]
            (admin-grant! ctx boundedContext)
            (mapv event-type-object (db/query (ds ctx) [(str "SELECT " event-type-columns " FROM "
                                                             (db/schema-ident boundedContext)
                                                             ".event_types WHERE system_triggered_allowed = true ORDER BY name")]))))

(resolve! "commandTypes"
          (fn [ctx {:strs [boundedContext]} _]
            (admin-grant! ctx boundedContext)
            (mapv #(command-type-object ctx boundedContext (command-type-row (ds ctx) boundedContext (:name %)))
                  (db/query (ds ctx) [(str "SELECT name FROM " (db/schema-ident boundedContext) ".command_types ORDER BY name")]))))

;; --- rendering records for a grant ---------------------------------------------------

(defn- field-value [payload field]
  (let [[outer inner] (str/split field #"\." 2)]
    (if inner
      (let [o (get payload outer)] (when (and (map? o) (contains? o inner)) [(get o inner)]))
      (when (contains? payload outer) [(get payload outer)]))))

(defn- set-field [payload field v]
  (let [[outer inner] (str/split field #"\." 2)]
    (if inner (assoc-in payload [outer inner] v) (assoc payload outer v))))

(defn- scalar-str [v] ((requiring-resolve 'skilj.query/scalar->string) v))

(defn- identity-of? [r subject-key subject-value]
  (and (= (:external-subject r) subject-value)
       (or (nil? (:identity-subject-key r)) (= subject-key (:identity-subject-key r)))))

(defn grantee-grants
  "The caller's active private field grants in the bounded context, with
  their grantors."
  [ds context role-id]
  (mapv (fn [g] (assoc g :grantor (access/role ds (:grantor_role_id g))))
        (db/query ds [(str "SELECT * FROM " (db/schema-ident context)
                           ".private_field_grants WHERE grantee_role_id = ? AND status = 'active'") role-id])))

(defn- default-reader? [{:keys [kind addressee_field]} payload client-id r]
  (case kind
    "own" (= client-id (:id r))
    "addressed" (boolean (some-> (field-value payload addressee_field) first scalar-str (= (:external-subject r))))
    false))

(defn render
  "A record's payload as the grant `gr` (of the Role `r`) may see it -
  skilj's `render_event`/`render_command`: sensitive fields decrypted where
  the grant may read them (it can read sensitive data, or the Role is the
  subject) and the key still exists, private fields null unless the Role is
  entitled. `record` is `{:payload-json :sensitive-fields :private-fields
  :client-id :event-sequence :command-id}`."
  [ctx gr r {:keys [payload-json sensitive-fields private-fields client-id event-sequence command-id]} grants context]
  (let [ks (get-in ctx [:engine :key-service])
        ;; Each pass leaves the payload text untouched when it has no fields
        ;; to work on, and otherwise re-serialises it (null if unparseable).
        parse (fn [text] (try (json/read-str text) (catch Exception _ nil)))
        decrypted (if (empty? sensitive-fields)
                    payload-json
                    (json/write-str
                     (reduce (fn [p {:strs [field subject_key subject_field]}]
                            (let [subject (some-> (field-value p subject_field) first scalar-str)
                                  [ct] (field-value p field)]
                              (if (and subject (string? ct)
                                       (or (:can-read-sensitive gr) (identity-of? r subject_key subject)))
                                (if-let [k (when ks ((requiring-resolve 'skilj.encryption/active-data-key)
                                                     ks (ds ctx) context subject_key subject))]
                                  (try (set-field p field ((requiring-resolve 'skilj.encryption/decrypt-leaf) k ct))
                                       (catch Exception _ p))
                                  p)
                                p)))
                          (parse payload-json) sensitive-fields)))
        payload (when (seq private-fields) (parse decrypted))
        redacted (if (empty? private-fields)
                   decrypted
                   (json/write-str
                    (reduce (fn [p {:strs [field kind capability addressee_field] :as pf}]
                           (let [pf {:kind kind :addressee_field addressee_field}
                                 entitled (if (= "capability" kind)
                                            (contains? (:capabilities gr) capability)
                                            (or (default-reader? pf payload client-id r)
                                                (some (fn [g] (and (:grantor g) (= :active (:status (:grantor g)))
                                                                   (or (and (nil? (:event_sequence g)) (nil? (:command_id g)))
                                                                       (and event-sequence (= event-sequence (:event_sequence g)))
                                                                       (and command-id (= command-id (:command_id g))))
                                                                   (or (nil? (:field g)) (= field (:field g)))
                                                                   (default-reader? pf payload client-id (:grantor g))))
                                                      grants)))]
                             (if (or entitled (nil? (field-value p field))) p (set-field p field nil))))
                         payload private-fields)))]
    redacted))

;; --- events --------------------------------------------------------------------------

(defn event-type-protections [ds context]
  (into {} (map (fn [r] [(:name r) {:sensitive (json-list (:sensitive_fields r)) :private (json-list (:private_fields r))
                                    :owner (:owner_tag_key r)}]))
        (db/query ds [(str "SELECT name, owner_tag_key, sensitive_fields::text AS sensitive_fields,
                                   private_fields::text AS private_fields FROM " (db/schema-ident context) ".event_types")])))

(defn- distinct-names [names] (vec (distinct names)))

(defn- query-tags
  "The TagInput list as skilj resolves it (`resolve_query_tags`): at most 32,
  and a `plaintext` value of a stored blind key hashed as stored, at the
  generation stored now (§207). That needs a grant that can read sensitive
  fields, since the answer says whether the value is in use. A plaintext
  value of a plain key is used as it is, and a value without the flag is
  never hashed, so a hash read back from an event finds it."
  [ctx context gr tags]
  (when tags
    (when (> (count tags) 32) (throw (ex-info "tags" {:skilj/error :too-many-tags})))
    (let [parsed (mapv (fn [{:strs [key value plaintext]}] {:key key :value value :plaintext (boolean plaintext)}) tags)
          idx (get-in ctx [:engine :blind-index])
          blind-keys (when (some :plaintext parsed)
                       (let [stored (blind/stored (ds ctx) context)]
                         (doseq [{:keys [tag-key key-generation]} stored]
                           (when idx (blind/observe-generation! idx context tag-key key-generation)))
                         (into #{} (map :tag-key) stored)))]
      (mapv (fn [{:keys [key value plaintext]}]
              (if (and plaintext (some? value) (contains? blind-keys key))
                (do (when-not (:can-read-sensitive gr) (throw (blind/lookup-not-granted key)))
                    {:key key :value (if idx (blind/blind idx context key value) (throw (blind/not-declared context key)))})
                {:key key :value value}))
            parsed))))

(defn- events-matching
  "skilj's `query_events_select` over the stored events: of the types (any
  when none), carrying any of the tags (when given), after `after`, up to
  `up-to`, with the correlation id, of the grant's owner; at most `max`."
  [ctx context gr {:keys [types tags after up-to correlation-id max]}]
  (let [s (db/schema-ident context)
        prot (event-type-protections (ds ctx) context)
        rows (db/query (ds ctx)
                       (cond-> [(str "SELECT e.sequence, e.event_type_name, e.payload, e.metadata_client_id,"
                                     " e.metadata_correlation_id, e.tags::text AS tags FROM " s ".events e"
                                     " WHERE e.sequence > ? AND (?::bigint IS NULL OR e.sequence <= ?)"
                                     (when (seq types) " AND e.event_type_name = ANY(?::text[])")
                                     (when correlation-id " AND e.metadata_correlation_id = ?")
                                     " ORDER BY e.sequence")
                                (or after -1) up-to up-to]
                         (seq types) (conj (into-array String types))
                         correlation-id (conj correlation-id)))
        scope (:scope gr)]
    (->> rows
         (map (fn [r] (assoc r :tag-list (mapv (fn [t] {:key (get t "key") :value (get t "value")}) (json-list (:tags r))))))
         (filter (fn [r] (or (nil? tags) (some (set tags) (:tag-list r)))))
         (filter (fn [r] (let [owner (:owner (prot (:event_type_name r)))]
                           (or (nil? scope) (nil? owner) (some #(= {:key owner :value scope} %) (:tag-list r))))))
         (take (or max Long/MAX_VALUE))
         (map (fn [r] (assoc r :protections (prot (:event_type_name r))))))))

(defn- types-of! [ctx context names]
  (doseq [n (distinct-names names)]
    (when-not (db/query-one (ds ctx) [(str "SELECT 1 FROM " (db/schema-ident context) ".event_types WHERE name = ?") n])
      (throw (not-found "EventType" n))))
  (distinct-names names))

(defn render-event [ctx gr context grants row]
  (render ctx gr (access/role (ds ctx) (:role-id gr))
          {:payload-json (:payload row) :sensitive-fields (get-in row [:protections :sensitive])
           :private-fields (get-in row [:protections :private]) :client-id (:metadata_client_id row)
           :event-sequence (:sequence row)}
          grants context))

(defn blob-references
  "skilj-graphql's `blob_references`: the BlobReference objects of the
  well-formed references a rendered payload shows - after redaction, so a
  private blob field the reader isn't entitled to isn't listed."
  [rendered]
  (mapv (fn [{:keys [field reference]}]
          {"field" field "id" (get reference "$blob") "sha256" (get reference "sha256")
           "size" (str (get reference "size")) "mediaType" (get reference "media_type")})
        ((requiring-resolve 'skilj.blobs/rendered-refs) rendered)))

(defn queried-events
  "skilj-graphql's `queryEvents` for the caller: each event of `context` the
  caller's admin grant reaches, at most `:max-events-per-read`, as `[row
  rendered]` - the row (`:sequence`, `:event_type_name`, `:protections` ..)
  and its payload rendered for the grant. `args`: `:types` (none is every
  type), `:tags` (TagInput maps, `\"key\"`, `\"value\"`, `\"plaintext\"`),
  `:after`, `:up-to`, `:correlation-id`."
  [ctx context {:keys [types tags after up-to correlation-id]}]
  (let [gr (admin-grant! ctx context)
        types (types-of! ctx context types)
        tags (query-tags ctx context gr tags)
        grants (grantee-grants (ds ctx) context (:role-id gr))
        max (get-in ctx [:engine :max-events-per-read] 1000)]
    (mapv (fn [row] [row (render-event ctx gr context grants row)])
          (events-matching ctx context gr {:types types :tags tags :after after :up-to up-to
                                           :correlation-id correlation-id :max max}))))

(defn counted-events
  "skilj-graphql's `countEvents` for the caller: how many events of
  `context` the caller's admin grant reaches. `args` as `queried-events`'
  `:types`, `:tags` and `:correlation-id`."
  [ctx context {:keys [types tags correlation-id]}]
  (let [gr (admin-grant! ctx context)
        types (types-of! ctx context types)
        tags (query-tags ctx context gr tags)]
    (count (events-matching ctx context gr {:types types :tags tags :correlation-id correlation-id}))))

(resolve! "queryEvents"
          (fn [ctx {:strs [boundedContext eventTypes tags afterSequence upToSequence correlationId]} _]
            (mapv (fn [[row rendered]] {"sequence" (:sequence row) "payload" rendered "blobs" (blob-references rendered)})
                  (queried-events ctx boundedContext {:types eventTypes :tags tags :after afterSequence
                                                      :up-to upToSequence :correlation-id correlationId}))))

(resolve! "countEvents"
          (fn [ctx {:strs [boundedContext eventTypes tags correlationId]} _]
            (counted-events ctx boundedContext {:types eventTypes :tags tags :correlation-id correlationId})))

(resolve! "searchUsedTags"
          (fn [ctx {:strs [boundedContext key prefix limit eventTypeName]} _]
            (let [gr (admin-grant! ctx boundedContext)
                  limit (min (or limit 20) 100 (get-in ctx [:engine :max-events-per-read] 1000))]
              (when (and eventTypeName (not (event-type-row (ds ctx) boundedContext eventTypeName)))
                (throw (not-found "EventType" eventTypeName)))
              (mapv (fn [{:keys [key value]}] {"key" key "value" value})
                    (if eventTypeName
                      (reads/search-used-tags (ds ctx) {:bounded-context boundedContext :event-type eventTypeName
                                                        :scope (:scope gr)} key (or prefix "") limit)
                      (reads/search-used-tags (ds ctx) {:bounded-context boundedContext :scope (:scope gr)}
                                              key (or prefix "") limit))))))

(resolve! "inspectEvent"
          (fn [ctx {:strs [boundedContext sequence]} _]
            (let [gr (admin-grant! ctx boundedContext)
                  s (db/schema-ident boundedContext)
                  row (or (db/query-one (ds ctx) [(str "SELECT sequence, event_type_name, payload, metadata_client_id,"
                                                       " metadata_created_at, metadata_correlation_id, metadata_causation_id,"
                                                       " tags::text AS tags, origin_kind, origin_source_content,"
                                                       " origin_source_context, origin_command_id FROM " s ".events WHERE sequence = ?")
                                                  sequence])
                          (throw (not-found "Event" (str sequence))))
                  prot (get (event-type-protections (ds ctx) boundedContext) (:event_type_name row))
                  tag-list (mapv (fn [t] {:key (get t "key") :value (get t "value")}) (json-list (:tags row)))
                  _ (when (and (:scope gr) (:owner prot)
                               (not-any? #(= {:key (:owner prot) :value (:scope gr)} %) tag-list))
                      (throw (ex-info "scope" {:skilj/error :grant-scope-mismatch})))
                  grants (grantee-grants (ds ctx) boundedContext (:role-id gr))
                  command (when (:origin_command_id row)
                            (db/query-one (ds ctx) [(str "SELECT id, command_type_name, payload, metadata_client_id FROM " s
                                                         ".commands WHERE id = ?") (:origin_command_id row)]))
                  ct-row (when command (command-type-row (ds ctx) boundedContext (:command_type_name command)))
                  stance (reduce (fn [st {:keys [event_type_name sequence]}]
                                   (case event_type_name
                                     "EventRetracted" (assoc st :retracted sequence :doubted nil)
                                     "EventDoubted" (assoc st :doubted sequence)
                                     "DoubtLifted" (assoc st :doubted nil)
                                     st))
                                 {} (db/query (ds ctx) [(str "SELECT sequence, event_type_name FROM " s ".event_tags"
                                                             " WHERE tag_key = ANY(?::text[]) AND tag_value = ? ORDER BY sequence")
                                                        (into-array String ["skilj_retracts" "skilj_doubts"]) (str sequence)]))
                  protected-source (or (seq (:sensitive prot)) (seq (:private prot)))]
              {"event" {"createdAt" (rfc3339 (db/->instant (:metadata_created_at row)))
                        "correlationId" (:metadata_correlation_id row) "causationId" (:metadata_causation_id row)
                        "origin" {"kind" (str/upper-case (:origin_kind row))
                                  "sourceContent" (when (:origin_source_content row)
                                                    (if protected-source "[redacted]" (:origin_source_content row)))
                                  "sourceContext" (:origin_source_context row)
                                  "triggeringCommandType" (when ct-row (command-type-object ctx boundedContext ct-row))
                                  "triggeringCommandPayload"
                                  (when command
                                    (render ctx gr (access/role (ds ctx) (:role-id gr))
                                            {:payload-json (:payload command)
                                             :sensitive-fields (json-list (:sensitive_fields ct-row))
                                             :private-fields (json-list (:private_fields ct-row))
                                             :client-id (:metadata_client_id command) :command-id (:id command)}
                                            grants boundedContext))}}
               "renderedPayload" (render-event ctx gr boundedContext grants (assoc row :protections prot))
               "retractedBy" (:retracted stance) "doubtedBy" (:doubted stance)})))

;; --- commands ------------------------------------------------------------------------

(defn reserved-key!
  "Refuses an idempotency key over 255 characters, or under a prefix skilj
  keeps for its own keys."
  [key]
  (when key
    (when (> (.codePointCount ^String key 0 (count key)) 255)
      (throw (ex-info "too long" {:skilj/error :idempotency-key-too-long})))
    (when (some #(str/starts-with? key %) ["skilj-cross-context-route:" "skilj-deadline:" "skilj-parked-delivery:"
                                          "skilj-approval:"])
      (throw (ex-info "reserved" {:skilj/error :reserved-idempotency-key-prefix
                                  :skilj.rest/message ((requiring-resolve 'skilj.rest/message-for)
                                                       "reserved_idempotency_key_prefix"
                                                       {"RESERVED_IDEMPOTENCY_KEY_PREFIX" "skilj-cross-context-route:"})})))))

(defn command-definition [ctx context name]
  (some #(when (= name (:name %)) %) (:command-types (declared-context ctx context))))

(defn- authorise-submission!
  "skilj's `authorise_command_submission`: a write or admin grant, an active
  bounded context, a payload on the schema, of the grant's owner."
  [ctx gr context ct-row raw-payload]
  (when-not (#{:write :admin} (:level gr))
    (throw (ex-info "level" {:skilj/error :insufficient-access-level})))
  (when-not (= "active" (:status (db/query-one (ds ctx) ["SELECT status FROM bounded_contexts WHERE name = ?" context])))
    (throw (ex-info "archived" {:skilj/error :bounded-context-archived})))
  (when (seq ((requiring-resolve 'skilj.schema/errors) (:schema ct-row) raw-payload))
    (throw (ex-info "payload" {:skilj/error :invalid-payload})))
  (when-let [owner (and (:scope gr) (:owner_tag_key ct-row))]
    (let [tags ((requiring-resolve 'skilj.query/derive-tags)
                (remove :blind (mapv (requiring-resolve 'skilj.query/json->mapping) (json-list (:tag_mappings ct-row))))
                (json/read-str raw-payload))]
      (when-not (some #(and (= owner (:key %)) (= (:scope gr) (:value %))) tags)
        (throw (ex-info "scope" {:skilj/error :grant-scope-mismatch}))))))

(defn- required-role! [ctx caller context name]
  (let [definition (command-definition ctx context name)]
    (when-not definition
      (throw (g/coded-error "no_decider_registered" "this CommandType has no decide() registered in the running process")))
    (when-let [required (:required-role definition)]
      (when (not= required (:name caller))
        (throw (g/coded-error "insufficient_role" (str "this command type requires the caller's Role.name to be "
                                                       (json/write-ordered required))))))
    definition))

(defn- matching-objects
  "skilj's `visible_matching_events` and rendering: the grant's owner's
  matching events, the last `max`, and whether more were left out."
  [ctx gr context events]
  (let [prot (event-type-protections (ds ctx) context)
        scope (:scope gr)
        in-scope (filter (fn [e] (let [owner (:owner (prot (:event-type e)))]
                                   (or (nil? scope) (nil? owner) (some #(= {:key owner :value scope} %) (:tags e)))))
                         events)
        max (get-in ctx [:engine :max-events-per-read] 1000)
        visible (take-last max in-scope)
        grants (grantee-grants (ds ctx) context (:role-id gr))]
    [(mapv (fn [e] {"sequence" (:sequence e) "eventTypeName" (:event-type e)
                    "payload" (render-event ctx gr context grants
                                            {:payload (:payload-json e) :metadata_client_id (get-in e [:metadata :client-id])
                                             :sequence (:sequence e) :protections (prot (:event-type e))})})
           visible)
     (> (count in-scope) max)]))

(defn submit-for-role!
  "Submits one command for the Role `caller` under its grant `gr`, with
  skilj's `prepare_role_command` checks - for submitCommand and the agent
  endpoint alike. What `skilj.commands/submit!` returns."
  [ctx caller gr context {:strs [commandTypeName payload idempotencyKey correlationId causationId]}]
  (reserved-key! idempotencyKey)
  (let [ct-row (or (command-type-row (ds ctx) context commandTypeName) (throw (not-found "CommandType" commandTypeName)))
        _ (authorise-submission! ctx gr context ct-row payload)
        definition (required-role! ctx caller context commandTypeName)
        projs (:projections (declared-context ctx context))]
    ((requiring-resolve 'skilj.commands/submit!)
     (ds ctx) context commandTypeName nil definition
     {:raw-payload payload :client-id (:id caller) :idempotency-key idempotencyKey
      :correlation-id correlationId :causation-id causationId
      :instance-id (get-in ctx [:engine :instance-id]) :key-service (get-in ctx [:engine :key-service]) :blind-index (get-in ctx [:engine :blind-index])
      :payload-limits (get-in ctx [:engine :payload-limits]) :slow-warnings (get-in ctx [:engine :slow-warnings])
      :sync-projections (into {} (map (juxt :name identity)) (filter :sync projs))})))

(defn- submit-one
  "One command submitted for the caller - skilj-graphql's submitCommand
  after the grant is known. The SubmitCommandPayload."
  [ctx caller gr context args]
  (let [result (submit-for-role! ctx caller gr context args)
        base {"pendingApproval" false "proposalId" nil "matchingEvents" nil "matchingEventsTruncated" nil
              "correlationId" nil "rejectionReason" nil "rejectionKind" nil}]
    (case (:outcome result)
      :pending-approval (assoc base "accepted" false "deduplicated" false "triggeredEventSequences" nil
                               "pendingApproval" true "proposalId" (:proposal-id result))
      :accepted (assoc base "accepted" true "deduplicated" false "triggeredEventSequences" (mapv :sequence (:events result))
                       "correlationId" (get-in result [:command :metadata :correlation-id]))
      :deduplicated (assoc base "accepted" true "deduplicated" true "triggeredEventSequences" (vec (:sequences result)))
      :rejected (let [[matching truncated] (when (= :admin (:level gr))
                                             (matching-objects ctx gr context (:matching-events result)))]
                  (assoc base "accepted" false "deduplicated" false "triggeredEventSequences" nil
                         "rejectionReason" (:reason result) "rejectionKind" (:kind result)
                         "matchingEvents" matching "matchingEventsTruncated" (when (= :admin (:level gr)) truncated))))))

(resolve! "submitCommand"
          (fn [ctx {:strs [boundedContext idempotencyKey] :as args} _]
            (let [caller (caller! ctx)]
              (reserved-key! idempotencyKey)
              (let [gr (or (access/grant (ds ctx) (:id caller) boundedContext) (throw (grant-not-active)))]
                (submit-one ctx caller gr boundedContext args)))))

(resolve! "submitCommands"
          (fn [ctx {:strs [boundedContext commands]} _]
            (let [caller (caller! ctx)
                  max (get-in ctx [:engine :max-items-per-batch] 100)]
              (when (> (count commands) max)
                (throw (g/coded-error "batch_too_large" (str "a batch carries at most " max " items, this one " (count commands)))))
              (let [gr (or (access/grant (ds ctx) (:id caller) boundedContext) (throw (grant-not-active)))]
                (mapv (fn [c]
                        (try {"result" (submit-one ctx caller gr boundedContext (into {} c)) "error" nil}
                             (catch clojure.lang.ExceptionInfo e
                               (let [[code message] (#'g/error-of e)
                                     {:keys [hint guide]} ((force @(requiring-resolve 'skilj.rest/guidance)) code)]
                                 {"result" nil "error" {"code" code "message" message "hint" hint "guide" guide}}))))
                      commands)))))

(resolve! "dryRunCommand"
          (fn [ctx {:strs [boundedContext commandTypeName payload]} _]
            (let [caller (caller! ctx)
                  gr (or (access/grant (ds ctx) (:id caller) boundedContext) (throw (grant-not-active)))
                  ct-row (or (command-type-row (ds ctx) boundedContext commandTypeName)
                             (throw (not-found "CommandType" commandTypeName)))]
              (when-not (= :admin (:level gr)) (throw (ex-info "level" {:skilj/error :insufficient-access-level})))
              (authorise-submission! ctx gr boundedContext ct-row payload)
              (let [definition (required-role! ctx caller boundedContext commandTypeName)
                    result ((requiring-resolve 'skilj.commands/dry-run)
                            (ds ctx) boundedContext commandTypeName nil definition
                            {:raw-payload payload :key-service (get-in ctx [:engine :key-service]) :blind-index (get-in ctx [:engine :blind-index])
                 :payload-limits (get-in ctx [:engine :payload-limits])})
                    [matching truncated] (matching-objects ctx gr boundedContext (:all-matching-events result))
                    prot (event-type-protections (ds ctx) boundedContext)
                    r (access/role (ds ctx) (:role-id gr))]
                {"accepted" (:accepted result) "rejectionReason" (:reason result) "rejectionKind" (:kind result)
                 "events" (mapv (fn [e]
                                  (let [{:keys [sensitive private]} (prot (:event-type e))
                                        p (reduce (fn [p {:strs [field subject_key subject_field]}]
                                                    (let [subject (some-> (field-value p subject_field) first scalar-str)]
                                                      (if (or (nil? (field-value p field))
                                                              (and subject (or (:can-read-sensitive gr) (identity-of? r subject_key subject))))
                                                        p
                                                        (set-field p field nil))))
                                                  (json/read-str (:payload-json e)) sensitive)]
                                    {"eventTypeName" (:event-type e)
                                     "payload" (render ctx gr r {:payload-json (json/write-str p) :private-fields private
                                                                 :client-id (:id caller)}
                                                       (grantee-grants (ds ctx) boundedContext (:role-id gr)) boundedContext)}))
                                (:events result))
                 "matchingEvents" matching "matchingEventsTruncated" truncated}))))

;; --- projections ---------------------------------------------------------------------

(defn- consumed-types [ds context table projection & [status]]
  (mapv event-type-object
        (db/query ds (cond-> [(str "SELECT " (->> (str/split event-type-columns #",")
                                                   (map str/trim)
                                                   (map #(str "et." %))
                                                   (str/join ", "))
                                   " FROM " (db/schema-ident context) ".event_types et JOIN " (db/schema-ident context) "." table
                                   " j ON j.event_type_name = et.name WHERE j.projection_name = ?"
                                   (when status " AND j.status = ?") " ORDER BY et.name")
                              projection]
                       status (conj status)))))

(defn rebuild-object [ds context projection status]
  (when-let [r (db/query-one ds [(str "SELECT * FROM " (db/schema-ident context)
                                      ".projection_rebuilds WHERE projection_name = ? AND status = ?") projection status])]
    {"schema" (:schema r) "schemaVersion" (:schema_version r)
     "consumedEventTypes" (consumed-types ds context "projection_rebuild_consumed_event_types" projection status)
     "sync" (:sync r) "caughtUpTo" (:caught_up_to r) "status" (str/upper-case status)}))

(defn projection-object [ds context row]
  {"name" (:name row) "schema" (:schema row) "schemaVersion" (:schema_version row)
   "consumedEventTypes" (consumed-types ds context "projection_consumed_event_types" (:name row))
   "sync" (:sync row) "ownerTagKey" (:owner_tag_key row) "requiresCapability" (:requires_capability row)
   "caughtUpTo" (:caught_up_to row)
   "pendingRebuild" (rebuild-object ds context (:name row) "pending")
   "buildingRebuild" (rebuild-object ds context (:name row) "building")})

(defn- projection-rows [ds context]
  (sort-by :name (db/query ds [(str "SELECT * FROM " (db/schema-ident context) ".projections")])))

(defn projection-row [ds context name]
  (db/query-one ds [(str "SELECT * FROM " (db/schema-ident context) ".projections WHERE name = ?") name]))

(resolve! "projections"
          (fn [ctx {:strs [boundedContext]} _]
            (admin-grant! ctx boundedContext)
            (mapv #(projection-object (ds ctx) boundedContext %) (projection-rows (ds ctx) boundedContext))))

(defn declared-projection [ctx context name]
  (some #(when (= name (:name %)) %) (:projections (declared-context ctx context))))

(defn- requires-capability [ctx context name]
  ;; skilj asks the running process; a projection this instance doesn't
  ;; declare is read from its stored registration.
  (or (:requires-capability (declared-projection ctx context name))
      (:requires_capability (projection-row (ds ctx) context name))))

(resolve! "projectionSchema"
          (fn [ctx {:strs [boundedContext name]} _]
            (let [gr (read-grant! ctx boundedContext)
                  cap (requires-capability ctx boundedContext name)]
              (when (and cap (not (contains? (:capabilities gr) cap))) (throw (not-found "Projection" name)))
              (projection-object (ds ctx) boundedContext
                                 (or (projection-row (ds ctx) boundedContext name) (throw (not-found "Projection" name)))))))

(defn require-admitted!
  "skilj-graphql's `require_admitted`: the projection has a type in the
  caller's schema; else not found, or not in the schema."
  [ctx context name]
  ;; By the pair: another projection's type can have the name this one's would.
  (when-not (some #(and (= context (:context %)) (= name (:projection %))) (vals (:projections ctx)))
    (when-not (projection-row (ds ctx) context name) (throw (not-found "Projection" name)))
    (throw (g/coded-error "projection_not_in_schema"
                          (str "projection " (json/write-ordered context) "/" (json/write-ordered name)
                               " has no GraphQL type in this schema (see the server log for why it was excluded)")))))

(defn- readable-projection
  "The registration of a projection the grant `gr` may read, and the
  capability it requires: `[row capability]`."
  [ctx gr context name]
  (let [cap (requires-capability ctx context name)]
    (when (and cap (not (contains? (:capabilities gr) cap))) (throw (not-found "Projection" name)))
    [(or (projection-row (ds ctx) context name) (throw (not-found "Projection" name))) cap]))

(defn- stored-instances
  "The stored rows of a projection's instances `ks`, by key."
  [ctx context name ks]
  (into {} (map (juxt :key identity))
        (db/query (ds ctx) [(str "SELECT key, state, owner, as_of_sequence FROM " (db/schema-ident context)
                                 ".projection_state WHERE projection_name = ? AND key = ANY(?::text[])")
                            name (into-array String ks)])))

(defn- projection-instance
  "skilj-graphql's `projection_instance`: the instance `key`, `stored` its
  row (nil without one), as its ProjectionResult object, for the grant
  `gr`: decrypted when the projection declares a `:subject-key` and the
  grant may read that subject (it can read sensitive data, or the Role is
  the subject)."
  [ctx gr context name key [row cap] stored caught-up?]
  (let [{:keys [initial subject-key]} (declared-projection ctx context name)
        stored-state (json/read-str (or (:state stored) (some-> initial json/write-str) "{}"))
        state (if (and subject-key
                       (or (:can-read-sensitive gr)
                           (identity-of? (access/role (ds ctx) (:role-id gr)) subject-key key)))
                ((requiring-resolve 'skilj.encryption/reveal-projection-state)
                 (get-in ctx [:engine :key-service]) (ds ctx) context subject-key key stored-state)
                stored-state)]
    (when (and (:owner_tag_key row) (:scope gr) (not= (:scope gr) (:owner stored)))
      (throw (ex-info "scope" {:skilj/error :grant-scope-mismatch})))
    (when (and cap (not (contains? (:capabilities gr) cap)))
      (throw (ex-info "capability" {:skilj/error :capability-not-held})))
    (when-not caught-up?
      (throw (ex-info "timed out" {:skilj/error :projection-caught-up-timed-out})))
    {"__typename" (str context "_" name)
     "__key" key
     "__state" state
     "__asOfSequence" (let [a (:as_of_sequence stored)] (when (and a (>= a 0)) a))}))

(defn fetch-projection
  "skilj-graphql's `fetch_projection_result` for the grant `gr`: the
  instance `key` once the projection has caught up with `wait-for` (when
  given), as its ProjectionResult object."
  [ctx gr context name key wait-for]
  (let [readable (readable-projection ctx gr context name)
        latest (when wait-for
                 (or (:m (db/query-one (ds ctx) [(str "SELECT max(sequence) AS m FROM " (db/schema-ident context) ".events")]))
                     -1))]
    (when (and wait-for (> wait-for latest))
      (throw (g/coded-error "wait_for_sequence_not_committed"
                            (str "waitForSequence " wait-for " is past the latest committed sequence "
                                 latest " of " (json/write-ordered context)
                                 " - pass a sequence already committed, such as one a submitted command triggered"))))
    (let [caught-up? (or (nil? wait-for)
                         (loop [interval 20 waited 0]
                           (let [c (:caught_up_to (projection-row (ds ctx) context name))]
                             (cond (>= (or c -1) wait-for) true
                                   (>= waited (get-in ctx [:engine :projection-query-wait-timeout-ms] 5000)) false
                                   :else (do (Thread/sleep (long interval))
                                             (recur (min 250 (* 2 interval)) (+ waited interval)))))))]
      (projection-instance ctx gr context name key readable (get (stored-instances ctx context name [key]) key)
                           caught-up?))))

(resolve! "projection"
          (fn [ctx {:strs [boundedContext name key waitForSequence]} _]
            (let [gr (read-grant! ctx boundedContext)]
              (require-admitted! ctx boundedContext name)
              (fetch-projection ctx gr boundedContext name (or key "") waitForSequence))))

;; --- federation --------------------------------------------------------------------

;; `_service` selected with other fields: the caller's own schema, and nothing
;; for a caller without a credential. Selected alone, it is answered with the
;; published description before execution.
(resolve! "_service" (fn [ctx _ _]
                       (when-not (:caller ctx) (throw (g/omit-field)))
                       {"sdl" (some-> (:sdl ctx) deref)}))

(defn- representation-field [representation field]
  (when-not (map? representation) (throw (g/uncoded-error "internal: not an object")))
  (when-not (contains? representation field)
    (throw (g/uncoded-error (str "internal: key \"" field "\" not found"))))
  (let [v (get representation field)]
    (if (string? v) v (throw (g/uncoded-error "internal: not a string")))))

;; skilj-graphql's `entity_resolver`: each instance as `projection` answers it
;; for the caller, a projection's grant, registration and rows read once. One
;; that can't be answered fails them all.
(resolve! "_entities"
          (fn [ctx {:strs [representations]} _]
            (let [most (get-in ctx [:engine :max-events-per-read])
                  _ (when (> (count representations) most)
                      (throw (g/coded-error "query_too_expensive"
                                            (str "_entities requests " (count representations) " representations; at most "
                                                 most " are allowed"))))
                  wanted (mapv (fn [r]
                                 (let [type-name (representation-field r "__typename")
                                       key (representation-field r federation/projection-key-field)
                                       {:keys [context projection]} (or (get (:projections ctx) type-name)
                                                                        (throw (not-found "Projection type" type-name)))]
                                   [[context projection] key]))
                               representations)
                  grant-in (memoize #(read-grant! ctx %))
                  answers (into {}
                                (mapcat (fn [[context projection :as group]]
                                          (let [gr (grant-in context)
                                                readable (readable-projection ctx gr context projection)
                                                ks (into [] (comp (filter #(= group (first %))) (map second) (distinct)) wanted)
                                                stored (stored-instances ctx context projection ks)]
                                            (mapv (fn [k] [[group k] (projection-instance ctx gr context projection k readable
                                                                                          (get stored k) true)])
                                                  ks))))
                                (distinct (map first wanted)))]
              (mapv answers wanted))))

(resolve! "capabilityOverview"
          (fn [ctx _ _]
            (superadmin! ctx)
            (mapv (fn [context]
                    (let [projections (projection-rows (ds ctx) context)
                          required (into (sorted-set)
                                         (concat (keep :requires_capability projections)
                                                 (for [t ["event_types" "command_types"]
                                                       r (db/query (ds ctx) [(str "SELECT private_fields::text AS p FROM "
                                                                                  (db/schema-ident context) "." t)])
                                                       f (json-list (:p r))
                                                       :when (get f "capability")]
                                                   (get f "capability"))))
                          held (into (sorted-set) (for [{:keys [role_id]} (db/query (ds ctx) ["SELECT m.role_id FROM role_access_mappings m
                                                                                              JOIN roles r ON r.id = m.role_id
                                                                                              WHERE m.bounded_context = ? AND m.status = 'active'
                                                                                              AND r.status = 'active' ORDER BY m.id" context])
                                                        c (:capabilities (access/grant (ds ctx) role_id context))]
                                                    c))]
                      {"boundedContext" context "required" (vec required) "held" (vec held)
                       "requiredButNotHeld" (vec (remove held required)) "heldButNotRequired" (vec (remove required held))
                       "projections" (mapv #(projection-object (ds ctx) context %) projections)}))
                  (sort (map :name (db/query (ds ctx) ["SELECT name FROM bounded_contexts"]))))))

;; --- command queries -----------------------------------------------------------------

(defn- command-chunks
  "The bounded context's commands after the recording position, in recording
  order, read a chunk at a time - skilj's `collect_command_page`."
  [ds context after-position chunk]
  (lazy-seq
   (let [rows (db/query ds [(str "SELECT id, external_id, command_type_name, payload, metadata_client_id,"
                                 " metadata_created_at, metadata_correlation_id, consistency_tags::text AS tags FROM "
                                 (db/schema-ident context) ".commands WHERE id > ? ORDER BY id LIMIT ?")
                            after-position chunk])]
     (if (< (count rows) chunk)
       rows
       (concat rows (command-chunks ds context (:id (peek rows)) chunk))))))

(resolve! "fetchCommands"
          (fn [ctx {:strs [boundedContext commandTypes after before triggeredEvent correlationId afterCommandId]} _]
            (let [gr (admin-grant! ctx boundedContext)
                  s (db/schema-ident boundedContext)
                  types (mapv (fn [n] (or (command-type-row (ds ctx) boundedContext n) (throw (not-found "CommandType" n))))
                              (distinct-names commandTypes))
                  after (some-> after parse-rfc3339)
                  before (some-> before parse-rfc3339)
                  triggered (when triggeredEvent
                              (or (db/query-one (ds ctx) [(str "SELECT origin_command_id FROM " s ".events WHERE sequence = ?")
                                                          triggeredEvent])
                                  (throw (not-found "Event" (str triggeredEvent)))))
                  position (if afterCommandId
                             (:id (or (db/query-one (ds ctx) [(str "SELECT id FROM " s ".commands WHERE external_id = ?")
                                                              afterCommandId])
                                      (throw (not-found "Command" afterCommandId))))
                             -1)
                  max (get-in ctx [:engine :max-events-per-read] 1000)
                  type-names (set (map :name types))
                  ct-rows (into {} (map (fn [{:keys [name]}] [name (command-type-row (ds ctx) boundedContext name)]))
                                (db/query (ds ctx) [(str "SELECT name FROM " s ".command_types")]))
                  scope (:scope gr)
                  page (->> (command-chunks (ds ctx) boundedContext position (clojure.core/max max 1))
                            (filter (fn [c] (or (empty? type-names) (type-names (:command_type_name c)))))
                            (filter (fn [c] (let [^java.time.Instant at (db/->instant (:metadata_created_at c))]
                                              (and (or (nil? after) (not (.isBefore at after)))
                                                   (or (nil? before) (not (.isAfter at before)))))))
                            (filter (fn [c] (or (nil? triggered) (= (:origin_command_id triggered) (:id c)))))
                            (filter (fn [c] (or (nil? correlationId) (= correlationId (:metadata_correlation_id c)))))
                            (filter (fn [c] (let [owner (:owner_tag_key (ct-rows (:command_type_name c)))]
                                              (or (nil? scope) (nil? owner)
                                                  (some #(and (= owner (get % "key")) (= scope (get % "value")))
                                                        (json-list (:tags c)))))))
                            (take (clojure.core/max max 1))
                            vec)
                  grants (grantee-grants (ds ctx) boundedContext (:role-id gr))
                  r (access/role (ds ctx) (:role-id gr))]
              (mapv (fn [c]
                      (let [ct (ct-rows (:command_type_name c))
                            rendered (render ctx gr r {:payload-json (:payload c)
                                                       :sensitive-fields (json-list (:sensitive_fields ct))
                                                       :private-fields (json-list (:private_fields ct))
                                                       :client-id (:metadata_client_id c) :command-id (:id c)}
                                             grants boundedContext)]
                        {"id" (:external_id c)
                         "createdAt" (rfc3339 (db/->instant (:metadata_created_at c)))
                         "payload" rendered
                         "blobs" (blob-references rendered)}))
                    page))))

;; --- bounded context administration -------------------------------------------------

(defn hard-delete-context!
  "skilj's `hard_delete_bounded_context_with_trail`: the bounded context
  dropped, its grants and private field grants ended in the access trail by
  `actor-id`, its blobs queued for deletion."
  [ctx name actor-id]
  (let [s (db/schema-ident name)]
    (jdbc/with-transaction [tx (ds ctx)]
      (db/query tx ["SELECT name FROM bounded_contexts WHERE name = ? FOR UPDATE" name])
      (let [mapped (db/query tx ["SELECT role_id FROM role_access_mappings WHERE bounded_context = ?
                                  AND status = 'active' ORDER BY role_id FOR UPDATE" name])
            _ (db/execute! tx [(str "LOCK TABLE " s ".private_field_grants IN SHARE ROW EXCLUSIVE MODE")])
            private (db/query tx [(str "SELECT id, grantee_role_id FROM " s ".private_field_grants"
                                       " WHERE status = 'active' ORDER BY id")])]
        (when (:present (db/query-one tx ["SELECT to_regclass(?) IS NOT NULL AS present" (str s ".blobs")]))
          (db/execute! tx [(str "INSERT INTO blob_deletions (bounded_context, storage_key, requested_at)"
                                " SELECT ?, storage_key, now() FROM " s ".blobs WHERE bytes_removed_at IS NULL"
                                " ON CONFLICT DO NOTHING") name]))
        (db/execute! tx [(str "DROP SCHEMA " s " CASCADE")])
        (db/execute! tx ["DELETE FROM bounded_contexts WHERE name = ?" name])
        (doseq [{:keys [role_id]} mapped]
          (access/record! tx "AccessRevoked" role_id name actor-id {"reason" "bounded_context_deleted"}))
        (doseq [{:keys [id grantee_role_id]} private]
          (access/record! tx "PrivateFieldAccessRevoked" grantee_role_id name actor-id
                          {"grant_id" id "reason" "bounded_context_deleted"}))))))

(resolve! "deleteBoundedContext"
          (fn [ctx {:strs [name]} _]
            (let [caller (superadmin! ctx)
                  bc (or (db/query-one (ds ctx) ["SELECT status FROM bounded_contexts WHERE name = ?" name])
                         (throw (not-found "BoundedContext" name)))
                  before (or (context-object (ds ctx) name) (throw (not-found "BoundedContext" name)))
                  s (db/schema-ident name)]
              (cond
                (not= "archived" (:status bc)) (throw (ex-info "active" {:skilj/error :bounded-context-not-archived}))
                (= access/admin-context name) (throw (ex-info "admin" {:skilj/error :cannot-delete-admin-context})))
              (hard-delete-context! ctx name (:id caller))
              (try (db/execute! (ds ctx) ["SELECT pg_notify('skilj_registration_changed', '')"]) (catch Exception _ nil))
              before)))

(resolve! "setPayloadLimits"
          (fn [ctx {:strs [boundedContext maxPayloadBytes warnPayloadBytes]} _]
            (superadmin! ctx)
            (when (or (some-> maxPayloadBytes neg?) (some-> warnPayloadBytes neg?))
              (throw (ex-info "limit" {:skilj/error :invalid-payload-limit})))
            (when-not (db/query-one (ds ctx) ["SELECT 1 FROM bounded_contexts WHERE name = ?" boundedContext])
              (throw (not-found "BoundedContext" boundedContext)))
            (let [s (db/schema-ident boundedContext)]
              ;; A bounded context provisioned before the columns existed.
              (when (< (:n (db/query-one (ds ctx) ["SELECT count(*) AS n FROM information_schema.columns
                                                    WHERE table_schema = ? AND table_name = 'sequence'
                                                    AND column_name IN ('max_payload_bytes', 'warn_payload_bytes')"
                                                   (str "bc_" boundedContext)]))
                       2)
                (db/execute! (ds ctx) [(str "ALTER TABLE " s ".sequence"
                                          " ADD COLUMN IF NOT EXISTS max_payload_bytes BIGINT CHECK (max_payload_bytes >= 0),"
                                          " ADD COLUMN IF NOT EXISTS warn_payload_bytes BIGINT CHECK (warn_payload_bytes >= 0)")]))
              (db/execute! (ds ctx) [(str "UPDATE " s ".sequence SET max_payload_bytes = ?, warn_payload_bytes = ?")
                                     maxPayloadBytes warnPayloadBytes])
              (let [{:keys [max warn]} (pl/effective (get-in ctx [:engine :payload-limits] (pl/base {}))
                                                     {:max maxPayloadBytes :warn warnPayloadBytes})]
                {"boundedContext" boundedContext "maxPayloadBytes" max "warnPayloadBytes" warn
                 "maxPayloadBytesOverride" maxPayloadBytes "warnPayloadBytesOverride" warnPayloadBytes}))))

;; SnapshotInspection: one stored row of a snapshot the bounded context's
;; declaration names (skilj-graphql's `inspect_snapshot_field`). A scoped grant
;; on a snapshot with an owner dimension fails closed alike for a row owned by
;; someone else and for a value nothing has touched.
(resolve! "inspectSnapshot"
          (fn [ctx {:strs [boundedContext snapshotName tagValue]} _]
            (let [gr (admin-grant! ctx boundedContext)
                  snapshot (or (some #(when (= snapshotName (:name %)) %)
                                     (:snapshots (declared-context ctx boundedContext)))
                               (throw (not-found "Snapshot" snapshotName)))
                  row ((requiring-resolve 'skilj.snapshots/stored-row) (ds ctx) boundedContext snapshot tagValue)
                  scoped (and (:owner-tag-key snapshot) (:scope gr))]
              (when (and scoped (or (nil? row) (not= (:scope gr) (:owner row))))
                (throw (ex-info "scope" {:skilj/error :grant-scope-mismatch})))
              (when row
                {"tagKey" (:tag-key snapshot)
                 "tagValue" tagValue
                 "version" (:version row)
                 "asOfSequence" (:as-of-sequence row)
                 "state" (:state-json row)
                 "updatedAt" (rfc3339 (:updated-at row))}))))

;; --- private field grants -----------------------------------------------------------

(defn- pfg-object
  "A private field grant row as the PrivateFieldGrant type shows it."
  [ctx context {:keys [id grantor_role_id grantee_role_id event_sequence command_id field status created_at revoked_at]}]
  {"id" id
   "grantor" (role-object (access/role (ds ctx) grantor_role_id))
   "grantee" (role-object (access/role (ds ctx) grantee_role_id))
   "eventSequence" event_sequence
   "commandId" (when command_id
                 (:external_id (db/query-one (ds ctx) [(str "SELECT external_id FROM " (db/schema-ident context)
                                                            ".commands WHERE id = ?") command_id])))
   "field" field
   "status" (str/upper-case status)
   "createdAt" (rfc3339 (db/->instant created_at))
   "revokedAt" (rfc3339 (some-> revoked_at db/->instant))})

(defn- may-share!
  "skilj's `require_may_share`: the grantor is the record's default reader of
  the field (of any of its private fields, with no field named)."
  [{:keys [private-fields client-id payload-json]} field r]
  (if (nil? private-fields)
    (when (= "" field) (throw (ex-info "field" {:skilj/error :private-field-not-declared})))
    (let [payload (try (json/read-str payload-json) (catch Exception _ ::unparseable))
          addressee? (fn [{:strs [addressee_field]}]
                       (and addressee_field (not= ::unparseable payload)
                            (boolean (some-> (field-value payload addressee_field) first scalar-str
                                             (= (:external-subject r))))))
          entitled (if (nil? field)
                     (or (and (some #(= "own" (get % "kind")) private-fields) (= client-id (:id r)))
                         (boolean (some #(and (= "addressed" (get % "kind")) (addressee? %)) private-fields)))
                     (let [declared (or (some #(when (= field (get % "field")) %) private-fields)
                                        (throw (ex-info "field" {:skilj/error :private-field-not-declared})))]
                       (case (get declared "kind")
                         "own" (= client-id (:id r))
                         "addressed" (addressee? declared)
                         false)))]
      (when-not entitled (throw (ex-info "reader" {:skilj/error :not-default-private-reader}))))))

(defn- grant-private-field!
  [ctx context gr grantee-id record field {:keys [event-sequence command-id]}]
  (let [r (access/role (ds ctx) (:role-id gr))
        grantee (or (access/role (ds ctx) grantee-id) (throw (not-found "Role" grantee-id)))
        record (record)]
    (when (not= :active (:status grantee)) (throw (ex-info "role" {:skilj/error :role-not-active})))
    (may-share! record field r)
    (let [id (ids/token-id)
          now (ids/now)
          external-command-id (:external-id record)]
      (jdbc/with-transaction [tx (ds ctx)]
        (db/execute! tx [(str "INSERT INTO " (db/schema-ident context) ".private_field_grants (id, grantor_role_id,"
                              " grantee_role_id, event_sequence, command_id, status, created_at, revoked_at, field)"
                              " VALUES (?,?,?,?,?,'active',?,NULL,?)")
                         id (:id r) grantee-id event-sequence command-id now field])
        (access/record! tx "PrivateFieldAccessGranted" grantee-id context (:id r)
                        {"grant_id" id "event_sequence" event-sequence "command_id" external-command-id "field" field}))
      (pfg-object ctx context (db/query-one (ds ctx) [(str "SELECT * FROM " (db/schema-ident context)
                                                           ".private_field_grants WHERE id = ?") id])))))

(resolve! "grantPrivateFieldAccessForEvent"
          (fn [ctx {:strs [boundedContext granteeRoleId eventSequence field]} _]
            (let [gr (read-grant! ctx boundedContext)
                  _ (or (access/role (ds ctx) granteeRoleId) (throw (not-found "Role" granteeRoleId)))
                  row (when eventSequence
                        (or (db/query-one (ds ctx) [(str "SELECT sequence, event_type_name, payload, metadata_client_id FROM "
                                                         (db/schema-ident boundedContext) ".events WHERE sequence = ?")
                                                    eventSequence])
                            (throw (not-found "Event" (str eventSequence)))))]
              (grant-private-field!
               ctx boundedContext gr granteeRoleId
               (fn [] (when row
                        {:private-fields (or (get-in (event-type-protections (ds ctx) boundedContext)
                                                     [(:event_type_name row) :private])
                                             [])
                         :client-id (:metadata_client_id row) :payload-json (:payload row)}))
               field {:event-sequence eventSequence}))))

(resolve! "grantPrivateFieldAccessForCommand"
          (fn [ctx {:strs [boundedContext granteeRoleId commandId field]} _]
            (let [gr (read-grant! ctx boundedContext)
                  _ (or (access/role (ds ctx) granteeRoleId) (throw (not-found "Role" granteeRoleId)))
                  row (when commandId
                        (or (db/query-one (ds ctx) [(str "SELECT id, external_id, command_type_name, payload, metadata_client_id"
                                                         " FROM " (db/schema-ident boundedContext) ".commands WHERE external_id = ?")
                                                    commandId])
                            (throw (not-found "Command" commandId))))]
              (grant-private-field!
               ctx boundedContext gr granteeRoleId
               (fn [] (when row
                        {:private-fields (json-list (:private_fields (command-type-row (ds ctx) boundedContext
                                                                                      (:command_type_name row))))
                         :client-id (:metadata_client_id row) :payload-json (:payload row)
                         :external-id (:external_id row)}))
               field {:command-id (:id row)}))))

(resolve! "revokePrivateFieldAccess"
          (fn [ctx {:strs [boundedContext grantId]} _]
            (let [gr (read-grant! ctx boundedContext)
                  s (db/schema-ident boundedContext)
                  g (or (db/query-one (ds ctx) [(str "SELECT * FROM " s ".private_field_grants WHERE id = ?") grantId])
                        (throw (not-found "PrivateFieldGrant" grantId)))]
              (cond
                (not= (:role-id gr) (:grantor_role_id g)) (throw (ex-info "grantor" {:skilj/error :not-grantor}))
                (not= "active" (:status g)) (throw (ex-info "inactive" {:skilj/error :private-field-grant-not-active})))
              (jdbc/with-transaction [tx (ds ctx)]
                (when (zero? (:next.jdbc/update-count (first (db/execute! tx [(str "UPDATE " s ".private_field_grants SET status = 'revoked',"
                                                                    " revoked_at = ? WHERE id = ? AND status = 'active'")
                                                               (ids/now) grantId]))))
                  (throw (ex-info "inactive" {:skilj/error :private-field-grant-not-active})))
                (access/record! tx "PrivateFieldAccessRevoked" (:grantee_role_id g) boundedContext (:grantor_role_id g)
                                {"grant_id" grantId}))
              (pfg-object ctx boundedContext (db/query-one (ds ctx) [(str "SELECT * FROM " s ".private_field_grants WHERE id = ?")
                                                                     grantId])))))

(resolve! "listPrivateFieldGrants"
          (fn [ctx {:strs [boundedContext grantorRoleId]} _]
            (let [gr (read-grant! ctx boundedContext)
                  grantor (when grantorRoleId
                            (or (access/role (ds ctx) grantorRoleId) (throw (not-found "Role" grantorRoleId))))
                  subject (cond
                            (nil? grantor) (:role-id gr)
                            (= (:id grantor) (:role-id gr)) (:id grantor)
                            (= :admin (:level gr)) (:id grantor)
                            :else (throw (ex-info "level" {:skilj/error :insufficient-access-level})))]
              (->> (db/query (ds ctx) [(str "SELECT * FROM " (db/schema-ident boundedContext) ".private_field_grants")])
                   (filter #(= subject (:grantor_role_id %)))
                   (mapv #(pfg-object ctx boundedContext %))))))

;; --- projection rebuilds ------------------------------------------------------------

(defn- rebuild-change!
  "skilj-graphql's rebuildProjection/discardProjectionRebuild: an unscoped
  admin, a known projection with a staged rebuild; `f` applies the change.
  Answers with the rebuild as it then stands (`status`)."
  [ctx context name f status]
  (let [gr (admin-grant! ctx context)]
    (when (:scope gr) (throw (ex-info "scope" {:skilj/error :unscoped-admin-required})))
    (when-not (projection-row (ds ctx) context name) (throw (not-found "Projection" name)))
    (let [pending (rebuild-object (ds ctx) context name "pending")]
      (when-not pending (throw (ex-info "none" {:skilj/error :no-projection-rebuild-staged})))
      (f (ds ctx) context name)
      (if (= "pending" status) pending (rebuild-object (ds ctx) context name status)))))

(resolve! "rebuildProjection"
          (fn [ctx {:strs [boundedContext name]} _]
            (rebuild-change! ctx boundedContext name (requiring-resolve 'skilj.projections/rebuild!) "building")))

(resolve! "discardProjectionRebuild"
          (fn [ctx {:strs [boundedContext name]} _]
            (rebuild-change! ctx boundedContext name (requiring-resolve 'skilj.projections/discard-rebuild!) "pending")))

;; --- master keys --------------------------------------------------------------------

(defn- key-service! [ctx]
  (or (get-in ctx [:engine :key-service])
      (throw (ex-info "not configured" {:skilj/error :encryption-master-key-not-configured}))))

(defn- master-key-objects
  "skilj's master key overviews: every key's state row, the default key's
  first, with the bounded contexts it serves."
  [ctx ks]
  (let [assignments (into {} (map (juxt :bounded_context :key))
                          (db/query (ds ctx) ["SELECT bounded_context, key FROM encryption_key_assignments"]))
        contexts (map :name (db/query (ds ctx) ["SELECT name FROM bounded_contexts ORDER BY name"]))
        default-name (get-in ks [:provider :name])]
    (mapv (fn [{:keys [provider key version rotated_at retire_immediately rewrapped_at retired_below
                       created_by_skilj delete_after]}]
            {"provider" provider "key" key "version" version
             "rotatedAt" (rfc3339 (db/->instant rotated_at))
             "rewrapPending" (nil? rewrapped_at)
             "rewrappedAt" (rfc3339 (some-> rewrapped_at db/->instant))
             "retireImmediately" retire_immediately "retiredBelow" retired_below
             "createdBySkilj" created_by_skilj
             "deleteAfter" (rfc3339 (some-> delete_after db/->instant))
             "boundedContexts" (vec (filter (fn [c] (let [assigned (get assignments c)]
                                                      (cond (and (nil? key) (nil? assigned)) (= provider default-name)
                                                            (and key assigned) (= key assigned)
                                                            :else false)))
                                            contexts))})
          (db/query (ds ctx) ["SELECT provider, key, version, rotated_at, retire_immediately, rewrapped_at,
                               retired_below, created_by_skilj, delete_after FROM encryption_master_keys
                               ORDER BY key NULLS FIRST, provider"]))))

(resolve! "masterKeys"
          (fn [ctx _ _]
            (superadmin! ctx)
            (master-key-objects ctx (key-service! ctx))))

;; Rotation and assignment, as skilj's; the rewrap and retirement that follow
;; are the background lifecycle (skilj.master-keys/tick!).
(defn- master-key-object [ctx ks provider-name]
  (or (some #(when (= provider-name (get % "provider")) %) (master-key-objects ctx ks))
      (throw (g/uncoded-error "the key's state was not recorded"))))

(resolve! "rotateMasterKey"
          (fn [ctx {:strs [boundedContext retireImmediately]} _]
            (let [caller (superadmin! ctx)
                  ks (key-service! ctx)
                  rotate! (requiring-resolve 'skilj.master-keys/rotate!)
                  key (cond (nil? boundedContext) nil
                            (= "" boundedContext) (throw (g/coded-error "database_error" "a record this request needed no longer exists"))
                            :else ((requiring-resolve 'skilj.master-keys/context-key) (ds ctx) boundedContext))
                  provider ((requiring-resolve 'skilj.encryption/provider-for) ks key)]
              (when (and retireImmediately key
                         (not (:created_by_skilj ((requiring-resolve 'skilj.master-keys/state) (ds ctx) (:name provider)))))
                (throw (ex-info "refused" {:skilj/error :encryption-key-provider-refused :provider (:name provider)
                                           :message "skilj didn't create this key, so it doesn't retire its versions; retire them where the key is managed"})))
              (rotate! (ds ctx) provider key {:retire-immediately (boolean retireImmediately) :actor-role-id (:id caller)
                                              :bounded-context boundedContext})
              (master-key-object ctx ks (:name provider)))))

(resolve! "assignMasterKey"
          (fn [ctx {:strs [boundedContext key create]} _]
            (let [caller (superadmin! ctx)
                  ks (key-service! ctx)
                  st ((requiring-resolve 'skilj.master-keys/assign!) (ds ctx) ks boundedContext key (boolean create) (:id caller))]
              (master-key-object ctx ks (:provider st)))))

;; --- subject erasure ----------------------------------------------------------------

(resolve! "forgetSubject"
          (fn [ctx {:strs [boundedContext subjectKey subjectValue]} _]
            (admin-grant! ctx boundedContext)
            (let [k (try ((requiring-resolve 'skilj.erasure/forget!) (ds ctx) boundedContext subjectKey subjectValue)
                         (catch clojure.lang.ExceptionInfo e
                           (if (= :no-encryption-key (:skilj/error (ex-data e)))
                             (throw (not-found "EncryptionKey" (str subjectKey "/" subjectValue)))
                             (throw e))))]
              {"subjectKey" (:subject_key k) "subjectValue" (:subject_value k) "status" "DESTROYED"
               "createdAt" (rfc3339 (db/->instant (:created_at k)))
               "destroyedAt" (rfc3339 (some-> (:destroyed_at k) db/->instant))})))
