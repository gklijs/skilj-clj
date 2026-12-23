(ns skilj.graphql.templates
  "skilj-graphql's bounded context templating: `createBoundedContextFromTemplate`
  makes a tenant of a template - a new bounded context with the template's
  event types, command types (and approval policies) and projections, and a
  grant for a Role - and `resyncBoundedContextFromTemplate` copies the
  template's registrations into an existing tenant again. A tenant's
  commands and projections are dispatched to its template's declaration,
  and its blind tags hashed with its template's normalizer under keys of
  its own."
  (:require [clojure.string :as str]
            [skilj.access :as access]
            [skilj.approvals :as approvals]
            [skilj.blind :as blind]
            [skilj.db :as db]
            [skilj.graphql :as g]
            [skilj.graphql.registration :as reg]
            [skilj.graphql.resolvers :as r]
            [skilj.json :as json]))

(defn- ds [ctx] (get-in ctx [:engine :ds]))

(defn- json-list [s] (or (some-> s json/read-str) []))

(defn- context-row [ctx name]
  (db/query-one (ds ctx) ["SELECT name, status, template FROM bounded_contexts WHERE name = ?" name]))

(defn- event-type-args
  "A stored event type as registerEventType's arguments."
  [context row]
  {"boundedContext" context "name" (:name row) "schema" (:schema row)
   "tagMappings" (mapv (fn [{:strs [key field blind]}] {"key" key "field" field "blind" (boolean blind)})
                       (json-list (:tag_mappings row)))
   "ownerTagKey" (:owner_tag_key row)
   "sensitiveFields" (mapv (fn [{:strs [field subject_key subject_field]}]
                             {"field" field "subjectKey" subject_key "subjectField" subject_field})
                           (json-list (:sensitive_fields row)))
   "privateFields" (mapv (fn [{:strs [field kind capability addressee_field]}]
                           {"field" field "kind" (str/upper-case kind) "capability" capability
                            "addresseeField" addressee_field})
                         (json-list (:private_fields row)))
   "blobFields" (mapv (fn [{:strs [field subject_key subject_field]}]
                        {"field" field "subjectKey" subject_key "subjectField" subject_field})
                      (json-list (:blob_fields row)))
   "externalCreationAllowed" (:external_creation_allowed row)
   "directCreationAllowed" (:direct_creation_allowed row)
   "systemTriggeredAllowed" (:system_triggered_allowed row)
   "systemTriggeredSchedule" (:system_triggered_schedule row)
   "missedOccurrencePolicy" (some-> (:missed_occurrence_policy row) str/upper-case)
   "eventReadAllowed" (:event_read_allowed row)})

(defn- copy-registrations!
  "skilj's `apply_template_registrations`: the template's event types,
  command types with their approval policies, and projections registered
  in the tenant, as an unscoped admin of it."
  [ctx template tenant]
  (let [t (db/schema-ident template)
        n (db/schema-ident tenant)]
    ;; The tenant's blind tags before its types, which map them blind (§205).
    (blind/copy-to-tenant! (ds ctx) (get-in ctx [:engine :blind-index]) template tenant)
    (let [event-types (db/query (ds ctx) [(str "SELECT name, schema, tag_mappings::text AS tag_mappings, owner_tag_key,"
                                               " sensitive_fields::text AS sensitive_fields, private_fields::text AS private_fields,"
                                               " blob_fields::text AS blob_fields, external_creation_allowed,"
                                               " direct_creation_allowed, system_triggered_allowed, system_triggered_schedule,"
                                               " missed_occurrence_policy, event_read_allowed FROM " t ".event_types ORDER BY name")])]
      (doseq [row event-types]
        (reg/register-event-type! ctx (event-type-args tenant row)))
      (doseq [row (db/query (ds ctx) [(str "SELECT name, schema, tag_mappings::text AS tag_mappings, owner_tag_key,"
                                           " sensitive_fields::text AS sensitive_fields, private_fields::text AS private_fields,"
                                           " blob_fields::text AS blob_fields, rest_trigger_allowed FROM " t
                                           ".command_types ORDER BY name")])]
        (reg/register-command-type! ctx (assoc (select-keys (event-type-args tenant row)
                                                            ["boundedContext" "name" "schema" "tagMappings" "ownerTagKey"
                                                             "sensitiveFields" "privateFields" "blobFields"])
                                               "restTriggerAllowed" (:rest_trigger_allowed row)))
        (when-not (db/query-one (ds ctx) [(str "SELECT 1 FROM " n ".command_approval_policies WHERE command_type_name = ?")
                                          (:name row)])
          (when-let [p (db/query-one (ds ctx) [(str "SELECT approver_role, deadline_seconds, allow_self_approval FROM " t
                                                    ".command_approval_policies WHERE command_type_name = ?") (:name row)])]
            (when-not (approvals/deadline-in-range? (:deadline_seconds p))
              (throw (ex-info "policy" {:skilj/error :invalid-approval-policy})))
            (db/execute! (ds ctx) [(str "INSERT INTO " n ".command_approval_policies (command_type_name, approver_role,"
                                        " deadline_seconds, allow_self_approval) VALUES (?,?,?,?)")
                                   (:name row) (:approver_role p) (:deadline_seconds p) (:allow_self_approval p)]))))
      (let [copied (set (map :name event-types))]
        (doseq [p (db/query (ds ctx) [(str "SELECT name, schema, sync, requires_capability FROM " t ".projections ORDER BY name")])]
          (let [consumes (mapv :event_type_name
                               (db/query (ds ctx) [(str "SELECT event_type_name FROM " t ".projection_consumed_event_types"
                                                        " WHERE projection_name = ? ORDER BY event_type_name") (:name p)]))]
            (doseq [c consumes] (when-not (copied c) (throw (r/not-found "EventType" c))))
            (reg/register-projection! ctx tenant {"name" (:name p) "schema" (:schema p) "consumedEventTypes" consumes
                                                  "sync" (:sync p) "requiresCapability" (:requires_capability p)
                                                  :skilj.graphql.registration/keep-owner true})))))))

(r/resolve! "createBoundedContextFromTemplate"
  (fn [ctx {:strs [template name roleId level canReadSensitive scope]} _]
    (let [caller (r/caller! ctx)
          _ (access/require-superadmin! caller)
          source (or (context-row ctx template) (throw (r/not-found "BoundedContext" template)))]
      (or (access/role (ds ctx) roleId) (throw (r/not-found "Role" roleId)))
      (cond
        (context-row ctx name) (throw (ex-info "taken" {:skilj/error :bounded-context-name-taken}))
        (not (db/valid-context-name? name)) (throw (ex-info "invalid" {:skilj/error :invalid-bounded-context-name}))
        (not= "active" (:status source)) (throw (ex-info "archived" {:skilj/error :bounded-context-archived}))
        (:template source) (throw (ex-info "templated" {:skilj/error :template-itself-templated})))
      ((requiring-resolve 'skilj.context/ensure-context!) (ds ctx) name (:id caller))
      (db/execute! (ds ctx) ["UPDATE bounded_contexts SET template = ? WHERE name = ?" template name])
      (try
        (db/execute! (ds ctx) ["UPDATE bounded_contexts SET dispatch_template = ? WHERE name = ?" template name])
        (access/grant! (ds ctx) caller roleId name {:level (keyword (str/lower-case (str level)))
                                                    :can-read-sensitive canReadSensitive :scope scope})
        (copy-registrations! ctx template name)
        (catch Exception e
          (try (r/hard-delete-context! ctx name (:id caller))
               (catch Exception cleanup (.addSuppressed e cleanup)))
          (throw e)))
      (r/context-object (ds ctx) name))))

(r/resolve! "resyncBoundedContextFromTemplate"
  (fn [ctx {:strs [boundedContext]} _]
    (let [caller (r/caller! ctx)
          _ (access/require-superadmin! caller)
          tenant (or (context-row ctx boundedContext) (throw (r/not-found "BoundedContext" boundedContext)))
          source (some->> (:template tenant) (context-row ctx))]
      (cond
        (not= "active" (:status tenant)) (throw (ex-info "archived" {:skilj/error :bounded-context-archived}))
        (nil? source) (throw (ex-info "no template" {:skilj/error :bounded-context-has-no-template}))
        (not= "active" (:status source)) (throw (ex-info "archived" {:skilj/error :bounded-context-archived})))
      (copy-registrations! ctx (:template tenant) boundedContext)
      (r/context-object (ds ctx) boundedContext))))
