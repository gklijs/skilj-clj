(ns skilj.registry
  "Registering event types, command types and projections in a bounded
  context's `event_types`/`command_types`/`projections` tables - the rows
  skilj (Rust) reads its registrations from, so a type registered here is
  registered for Rust too, and the other way round.

  Registration is an idempotent upsert: an unchanged definition writes
  nothing (and so doesn't bump the registrations generation)."
  (:require [clojure.string :as str]
            [clojure.tools.logging :as log]
            [next.jdbc :as jdbc]
            [skilj.approvals :as approvals]
            [skilj.cron :as cron]
            [skilj.db :as db]
            [skilj.declarations :as decl]
            [skilj.errors :as errors]
            [skilj.fields :as fields]
            [skilj.ids :as ids]
            [skilj.json :as json]
            [skilj.projections :as projections]
            [skilj.query :as q]
            [skilj.schema :as schema]
            [skilj.blind :as blind]
            [skilj.blobs :as blobs]
            [skilj.scoping-tags :as scoping]
            [skilj.stances :as stances]
            [skilj.upgrade :as upgrade]))

(defn- json-array [s] (or (json/read-str s) []))

(def ^:private type-columns
  "name, schema, schema_version, owner_tag_key, registered_by_version,
   tag_mappings::text AS tag_mappings, sensitive_fields::text AS sensitive_fields,
   private_fields::text AS private_fields, blob_fields::text AS blob_fields")

(defn private-fields-json
  "A declaration's private fields as skilj stores them."
  [private-fields]
  (mapv (fn [{:keys [field kind capability addressee-field]}]
          {"field" field "kind" (some-> kind clojure.core/name) "capability" capability "addressee_field" addressee-field})
        private-fields))

(defn- check-definition!
  "What skilj-clj needs of a declaration's shape before skilj's checks can
  read it: a name, and tag mappings with a string key and field."
  [kind {:keys [name tag-mappings]}]
  (when-not (and (string? name) (seq name))
    (throw (ex-info (str kind " needs a :name") {:skilj/error :invalid-registration})))
  (doseq [m tag-mappings]
    (when-not (and (string? (:key m)) (string? (:field m)))
      (throw (ex-info (str kind " " name ": a tag mapping needs a string :key and :field")
                      {:skilj/error :invalid-registration :name name :mapping m})))))

(defn- check-stored-blind!
  "skilj's `check_blind_tag_mappings`, at the upsert: each mapping is blind
  exactly when the bounded context stores a blind tag for its key, so a type
  can't store in the clear what another hashes (§205)."
  [connectable context kind name tag-mappings]
  (when (seq tag-mappings)
    (let [stored (blind/stored-keys connectable context)]
      (when-not (every? #(= (boolean (:blind %)) (contains? stored (:key %))) tag-mappings)
        (throw (ex-info (str (decl/label kind) " " name " in bounded context " context ": "
                             (errors/message "blind_tag_mismatch"))
                        {:skilj/error :blind-tag-mismatch :bounded-context context :name name}))))))

(defn- skip-for-version?
  "Whether a newer application version registered the row, which an older
  one leaves alone (skilj's `registered_by_version`, §104)."
  [row version table name]
  (when (and version (:registered_by_version row) (> (:registered_by_version row) version))
    (log/warnf "skilj: %s %s was registered by application version %d, newer than %d; leaving it"
               table name (:registered_by_version row) version)
    true))

(defn- stored-declaration
  "A stored row as a declaration, for §101's check whether it is a newer
  shape of this instance's."
  [kind row]
  (cond-> {:name (:name row) :schema (:schema row)
           :tag-mappings (decl/tag-mappings-of (:tag_mappings row))
           :owner-tag-key (:owner_tag_key row)
           :sensitive-fields (decl/sensitive-fields-of (:sensitive_fields row))
           :private-fields (decl/private-fields-of (:private_fields row))
           :blob-fields (blobs/fields-of (:blob_fields row))}
    (and (= :event-type kind) (:system_triggered_allowed row))
    (assoc :schedule (:system_triggered_schedule row)
           :missed-occurrence-policy (:missed_occurrence_policy row))))

(defn older-than-stored?
  "skilj's §101, for a declaration refused as a narrowing of `row`: whether
  the stored registration is itself a valid evolution of this instance's,
  so a newer instance registered it and this one is only older."
  [kind problem row effective]
  (and (#{"schema_incompatible" "tag_mapping_key_dropped"} (:code problem))
       (empty? (decl/problems kind (stored-declaration kind row)
                              {:schema (schema/schema-text (:schema effective))
                               :tag-mappings (:tag-mappings effective)
                               :blob-fields (:blob-fields effective)}))))

(defn rederive-tags!
  "After a registration of an event or command type wrote its tag mappings
  (`previous` nil for a new type): skilj's re-derivation of the scoping tags
  of its pending proposals and parked deliveries."
  [tx context table name previous mappings mappings-text]
  (when (scoping/needs-rederive? previous mappings)
    (if (= "event_types" table)
      (scoping/rederive-event-type! tx context name mappings-text)
      (scoping/rederive-command-type! tx context name mappings-text))))

(defn effective-declaration
  "What startup registers for `definition` over the stored `row` (nil for a
  new type): the declaration with the stored protections it lacks kept
  (§102) and every stored blob field with a subject it doesn't declare
  (`keep_stored_blob_subjects`). `[declaration kept-protections?]`."
  [definition row]
  (let [[effective kept?] (decl/keep-stored-protections definition row)]
    [(update effective :blob-fields #(blobs/keep-stored-subjects % (blobs/fields-of (:blob_fields row)))) kept?]))

(defn- register-type!
  "Upserts an event or command type, as skilj's startup reconciles one
  (`decide_event_type`, `decide_command_type`): a row a newer application
  version wrote is left alone (§104); otherwise the declaration, with the
  stored protections it lacks kept (§102), is checked as skilj checks it and
  refused with the first problem, unless the refusal only says the stored
  row is a newer shape of it (§101). Its schema version is 1 when it is
  created and goes up by one whenever its schema changes, as skilj keeps it.
  `extra` holds the table's own columns (`{column value}`). Returns
  :written when it wrote anything, :unchanged when the stored row is the
  declaration already, and :kept when it kept a newer one."
  [tx context table kind-label {:keys [name] :as definition} extra app-version]
  (check-definition! kind-label definition)
  (let [kind (if (= "event_types" table) :event-type :command-type)
        table-name (str (db/schema-ident context) "." table)
        extra (sort-by key extra)
        row (db/query-one tx [(str "SELECT " type-columns
                                   (apply str (map #(str ", " (key %)) extra))
                                   " FROM " table-name " WHERE name = ? FOR UPDATE") name])]
    (if (and row (skip-for-version? row app-version table name))
      :kept
      (let [[effective kept?] (effective-declaration definition row)
            problem (first (decl/problems kind effective (decl/stored-shape row)))]
        (cond
          (and problem row (older-than-stored? kind problem row effective))
          (do (log/warnf "skilj: %s %s is registered with a newer definition than this instance declares; keeping it"
                         kind-label name)
              :kept)

          problem (throw (decl/refusal problem context kind name))

          :else
          (let [{:keys [tag-mappings owner-tag-key sensitive-fields private-fields blob-fields]} effective
                _ (check-stored-blind! tx context kind name tag-mappings)
                _ (when kept?
                    (log/warnf (str "skilj: %s %s/%s declares fewer protections (sensitive or private fields, owner"
                                    " tag key) than the stored registration; keeping the stored ones")
                               kind-label context name))
                schema-text (schema/schema-text (:schema effective))
                mappings-text (json/write-str (mapv q/mapping->json tag-mappings))
                mappings (json/read-str mappings-text)
                sensitive-text (json/write-str (mapv (fn [{:keys [field subject-key subject-field]}]
                                                       {"field" field "subject_key" subject-key "subject_field" subject-field})
                                                     sensitive-fields))
                private-text (json/write-str (private-fields-json private-fields))
                blob-text (json/write-str (blobs/->json blob-fields))]
            (cond
              (nil? row)
              (do (db/execute! tx (into [(str "INSERT INTO " table-name " (name, schema, schema_version,"
                                              " tag_mappings, owner_tag_key, registered_by_version, sensitive_fields, private_fields,"
                                              " blob_fields"
                                              (apply str (map #(str ", " (key %)) extra))
                                              ") VALUES (?, ?, 1, ?::jsonb, ?, ?, ?::jsonb, ?::jsonb, ?::jsonb"
                                              (apply str (repeat (count extra) ", ?")) ")")
                                         name schema-text mappings-text owner-tag-key app-version sensitive-text private-text
                                         blob-text]
                                        (map val extra)))
                  (rederive-tags! tx context table name nil mappings mappings-text)
                  :written)

              (and (= schema-text (:schema row))
                   (= mappings (json/read-str (:tag_mappings row)))
                   (= owner-tag-key (:owner_tag_key row))
                   (= (json/read-str sensitive-text) (json-array (:sensitive_fields row)))
                   (= (json/read-str private-text) (json-array (:private_fields row)))
                   (= (json/read-str blob-text) (json-array (:blob_fields row)))
                   (every? (fn [[column v]] (= v (get row (keyword column)))) extra)
                   (or (nil? app-version) (= app-version (:registered_by_version row))))
              :unchanged

              :else
              (do (db/execute! tx (-> [(str "UPDATE " table-name " SET schema = ?,"
                                            " schema_version = schema_version + CASE WHEN schema = ? THEN 0 ELSE 1 END,"
                                            " tag_mappings = ?::jsonb, owner_tag_key = ?,"
                                            " registered_by_version = COALESCE(?, registered_by_version),"
                                            " sensitive_fields = ?::jsonb, private_fields = ?::jsonb, blob_fields = ?::jsonb"
                                            (apply str (map #(str ", " (key %) " = ?") extra))
                                            " WHERE name = ?")
                                       schema-text schema-text mappings-text owner-tag-key app-version sensitive-text
                                       private-text blob-text]
                                      (into (map val extra))
                                      (conj name)))
                  (rederive-tags! tx context table name (json-array (:tag_mappings row)) mappings mappings-text)
                  :written))))))))

(def missed-occurrence-policies
  "A scheduled event type's missed occurrence policy, as skilj stores it."
  {:replay-backlog "replay_backlog" :fire-once "fire_once" :skip "skip"})

(defn- check-schedule! [{:keys [name schedule missed-occurrence-policy scheduled-payload]}]
  (let [refuse (fn [msg] (throw (ex-info (str "event type " name " " msg)
                                         {:skilj/error :invalid-registration :name name})))]
    (cond
      ;; A schedule without a policy is skilj's missing_schedule_or_policy,
      ;; which skilj.declarations reports in skilj's order.
      (some? schedule)
      (do (when-not (cron/valid? schedule)
            (refuse (str "has a :schedule that isn't a valid cron expression: " (pr-str schedule))))
          (when-not (or (nil? missed-occurrence-policy) (missed-occurrence-policies missed-occurrence-policy))
            (refuse (str "has a :missed-occurrence-policy that isn't one of "
                         (vec (keys missed-occurrence-policies)))))
          (when-not (fn? scheduled-payload)
            (refuse "is scheduled, so it needs a :scheduled-payload function")))
      (or missed-occurrence-policy scheduled-payload)
      (refuse "has a :missed-occurrence-policy or :scheduled-payload but no :schedule"))))

(defn register-event-type!
  "Upserts an event type. `{:name :schema :tag-mappings [] :owner-tag-key
  nil}`, with the ways its events may be created and read -
  `:external-creation-allowed`, `:direct-creation-allowed` and
  `:event-read-allowed` (each false unless declared) - and for a scheduled
  type `:schedule` (a cron expression, see `skilj.cron`),
  `:missed-occurrence-policy` (`:replay-backlog`, `:fire-once` or `:skip`)
  and `:scheduled-payload`.

  Like everything else in the declaration, these are reconciled on every
  registration, as skilj does it: a type declared without a schedule has
  scheduling switched off, one declared without `:external-creation-allowed`
  takes no external events. Switching scheduling on (a new scheduled type
  included) sets the schedule position to now, so the occurrences before it
  never fire; nothing else moves the position or the last firing. Returns
  true when it wrote anything."
  [tx context {:keys [schedule missed-occurrence-policy] :as definition} app-version]
  (check-schedule! definition)
  (let [s (db/schema-ident context)
        existing (db/query-one tx [(str "SELECT system_triggered_allowed FROM " s
                                        ".event_types WHERE name = ? FOR UPDATE")
                                   (:name definition)])
        declared {"external_creation_allowed" (boolean (:external-creation-allowed definition))
                  "direct_creation_allowed" (boolean (:direct-creation-allowed definition))
                  "event_read_allowed" (boolean (:event-read-allowed definition))
                  "system_triggered_allowed" (some? schedule)
                  "system_triggered_schedule" schedule
                  "missed_occurrence_policy" (missed-occurrence-policies missed-occurrence-policy)}
        wrote (= :written (register-type! tx context "event_types" "event type" definition declared app-version))]
    (when (and wrote schedule (not (:system_triggered_allowed existing)))
      (db/execute! tx [(str "UPDATE " s ".event_types SET schedule_position = ? WHERE name = ?")
                       (ids/now) (:name definition)]))
    wrote))

(defn approval-policy
  "The approval policy a command type declares, as skilj's
  `CommandType::requires_approval`, `approval_role`,
  `approval_deadline_seconds` and `approval_allows_self_approval` give it:
  `{:approver-role :deadline-seconds :allow-self-approval}`, or nil when it
  doesn't require approval."
  [{:keys [requires-approval approval-role approval-deadline-seconds approval-allows-self-approval]}]
  (when requires-approval
    {:approver-role approval-role :deadline-seconds approval-deadline-seconds
     :allow-self-approval (boolean approval-allows-self-approval)}))

(defn- check-approval-declaration!
  "What skilj-clj needs of an approval declaration's shape."
  [{:keys [name requires-approval approval-role approval-deadline-seconds approval-allows-self-approval]}]
  (when-not (and (or (nil? requires-approval) (boolean? requires-approval))
                 (or (nil? approval-role) (string? approval-role))
                 (or (nil? approval-deadline-seconds) (int? approval-deadline-seconds))
                 (or (nil? approval-allows-self-approval) (boolean? approval-allows-self-approval)))
    (throw (ex-info (str "command type " name ": :requires-approval and :approval-allows-self-approval are booleans,"
                         " :approval-role a string and :approval-deadline-seconds an integer")
                    {:skilj/error :invalid-registration :name name}))))

(defn- set-approval-policy!
  "skilj's `set_command_approval_policy` for a policy declared in code:
  upserted at every startup that registers the type, never removed when a
  later one stops declaring it (the spec's CommandApprovalPolicy), and
  refused with invalid_approval_policy when its deadline is out of range.
  Returns true when it wrote anything."
  [tx context name {:keys [approver-role deadline-seconds allow-self-approval]}]
  (when-not (approvals/deadline-in-range? deadline-seconds)
    (throw (ex-info (str "command type " name " in bounded context " context ": "
                         (errors/message "invalid_approval_policy"))
                    {:skilj/error :invalid-approval-policy :bounded-context context :name name})))
  (let [s (db/schema-ident context)]
    (some? (db/query-one tx [(str "INSERT INTO " s ".command_approval_policies (command_type_name, approver_role,"
                                  " deadline_seconds, allow_self_approval) VALUES (?, ?, ?, ?)"
                                  " ON CONFLICT (command_type_name) DO UPDATE SET"
                                  " approver_role = EXCLUDED.approver_role,"
                                  " deadline_seconds = EXCLUDED.deadline_seconds,"
                                  " allow_self_approval = EXCLUDED.allow_self_approval"
                                  " WHERE (" s ".command_approval_policies.approver_role,"
                                  " " s ".command_approval_policies.deadline_seconds,"
                                  " " s ".command_approval_policies.allow_self_approval)"
                                  " IS DISTINCT FROM (EXCLUDED.approver_role, EXCLUDED.deadline_seconds,"
                                  " EXCLUDED.allow_self_approval)"
                                  " RETURNING command_type_name")
                             name approver-role deadline-seconds allow-self-approval]))))

(defn register-command-type!
  "Upserts a command type. `{:name :schema :tag-mappings [] :owner-tag-key
  nil :rest-trigger-allowed false}`, and to require approval
  `:requires-approval true` with `:approval-role` (the Role name an
  approver needs, default any admin), `:approval-deadline-seconds` (default
  none) and `:approval-allows-self-approval` (default false). The decide
  function and consistency query live in code, as in skilj (Rust). Returns
  true when it wrote anything."
  [tx context {:keys [name rest-trigger-allowed] :as definition} app-version]
  (check-approval-declaration! definition)
  (let [outcome (register-type! tx context "command_types" "command type" definition
                                {"rest_trigger_allowed" (boolean rest-trigger-allowed)} app-version)
        policy (approval-policy definition)
        policy-written (and policy (not= :kept outcome) (set-approval-policy! tx context name policy))]
    (boolean (or (= :written outcome) policy-written))))

(defn- check-projection-shape!
  "What skilj-clj needs of a projection declaration's shape."
  [{:keys [name consumes project] :as p}]
  (when-not (and (string? name) (fn? project) (seq consumes))
    (throw (ex-info "a projection needs a :name, a :project function and :consumes"
                    {:skilj/error :invalid-registration :projection name})))
  (when-not (or (nil? (:partition-count p)) (pos-int? (:partition-count p)))
    (throw (ex-info (str "projection " name "'s :partition-count must be a positive integer")
                    {:skilj/error :invalid-registration :projection name})))
  (when-not (or (nil? (:subject-key p)) (string? (:subject-key p)))
    (throw (ex-info (str "projection " name "'s :subject-key must be a string")
                    {:skilj/error :invalid-registration :projection name}))))

(defn shape-problem
  "The first thing skilj-clj needs of a declaration's shape before skilj's
  checks can read it, as the ex-info `start!` throws for it, or nil: a name
  and well-formed tag mappings, a complete schedule (a valid cron
  expression and a payload function), approval keys of the right types, a
  projection's `:project` and `:consumes`. `kind` is :event-type,
  :command-type or :projection."
  [kind definition]
  (try
    (case kind
      :event-type (do (check-definition! "event type" definition) (check-schedule! definition))
      :command-type (do (check-definition! "command type" definition) (check-approval-declaration! definition))
      :projection (check-projection-shape! definition))
    nil
    (catch clojure.lang.ExceptionInfo e e)))

(defn- update-live-projection!
  "Writes what a registration changes on the live row: always who may read
  (the owner tag key and the required capability) and the application
  version, and with a `trivial` change (`{:sync .. :consumes ..}`) the
  consumed types and sync flag."
  [tx context {:keys [name owner-tag-key requires-capability]} app-version {:keys [sync consumes] :as trivial}]
  (let [s (db/schema-ident context)]
    (if trivial
      (do (db/execute! tx [(str "UPDATE " s ".projections SET sync = ?, owner_tag_key = ?, requires_capability = ?,"
                                " registered_by_version = COALESCE(?, registered_by_version)"
                                " WHERE name = ?")
                           sync owner-tag-key requires-capability app-version name])
          (db/execute! tx [(str "DELETE FROM " s ".projection_consumed_event_types"
                                " WHERE projection_name = ?") name])
          (doseq [t (sort consumes)]
            (db/execute! tx [(str "INSERT INTO " s ".projection_consumed_event_types"
                                  " (projection_name, event_type_name) VALUES (?, ?)") name t])))
      (db/execute! tx [(str "UPDATE " s ".projections SET owner_tag_key = ?, requires_capability = ?,"
                            " registered_by_version = COALESCE(?, registered_by_version)"
                            " WHERE name = ?")
                       owner-tag-key requires-capability app-version name]))))

(defn- has-events-of? [tx context types]
  (and (seq types)
       (:e (db/query-one tx [(str "SELECT EXISTS (SELECT 1 FROM " (db/schema-ident context)
                                  ".events WHERE event_type_name = ANY(?::text[])) AS e")
                             (into-array String types)]))))

(defn register-projection!
  "Registers a projection - skilj's RegisterProjection, under the bounded
  context's sequence lock so the stream doesn't move while it is read.

  - New: created at schema version 1. A sync one is folded over the history
    now, so no event slips past it; an async one starts at the beginning and
    is caught up in the background.
  - A trivial change - sync turning async, or a consumed event type added or
    dropped that has no events - is applied to the live projection.
  - Any other change - the schema, a consumed type that has events, async
    turning sync - is staged as a pending rebuild, and the live projection
    keeps its definition and content until the rebuild is triggered
    (`skilj.core/rebuild-projection!`) and promoted. A pending rebuild is
    restaged, a building one left alone.

  Who may read (`:owner-tag-key`, `:requires-capability`) isn't part of what
  a rebuild replays: a change to it applies to the live projection at once.

  The schema may only change backwards compatibly. One that is an older
  version of the stored schema is left alone, with a warning: a newer
  instance registered it. Returns true when it wrote anything."
  [tx context {:keys [name schema sync consumes owner-tag-key requires-capability project] :as p}
   app-version]
  (check-projection-shape! p)
  (when-not (or (nil? requires-capability)
                (and (string? requires-capability) (fields/valid-capability-name? requires-capability)))
    (throw (ex-info (str "projection " name "'s :requires-capability must be 1 to 64 lowercase ASCII letters,"
                         " digits, _ or -")
                    {:skilj/error :invalid-capability-name :projection name})))
  (when-not (schema/valid-schema? schema)
    (throw (ex-info (str "projection " name " has no valid JSON Schema")
                    {:skilj/error :invalid-schema :name name})))
  (let [s (db/schema-ident context)
        schema-text (schema/schema-text schema)
        sync (boolean sync)
        consumes (set consumes)
        _ (db/query-one tx [(str "SELECT next_value FROM " s ".sequence FOR UPDATE")])
        row (db/query-one tx [(str "SELECT * FROM " s ".projections WHERE name = ? FOR UPDATE") name])
        stored-consumes (set (map :event_type_name
                                  (db/query tx [(str "SELECT event_type_name FROM " s
                                                     ".projection_consumed_event_types"
                                                     " WHERE projection_name = ?") name])))]
    (cond
      (nil? row)
      (do (db/execute! tx [(str "INSERT INTO " s ".projections (name, schema, schema_version, sync,"
                                " caught_up_to, owner_tag_key, requires_capability, registered_by_version)"
                                " VALUES (?, ?, 1, ?, NULL, ?, ?, ?)")
                           name schema-text sync owner-tag-key requires-capability app-version])
          (doseq [t (sort consumes)]
            (db/execute! tx [(str "INSERT INTO " s ".projection_consumed_event_types"
                                  " (projection_name, event_type_name) VALUES (?, ?)") name t]))
          (when sync
            (let [hi (:next_value (db/query-one tx [(str "SELECT next_value FROM " s ".sequence")]))]
              (projections/fold-history! tx context p -1 hi)
              (when (>= hi 0) (projections/set-caught-up! tx context name hi))))
          true)

      (skip-for-version? row app-version "projection" name) false

      (not (schema/backwards-compatible? (:schema row) schema-text))
      (if (schema/backwards-compatible? schema-text (:schema row))
        (do (log/warnf "skilj: projection %s/%s is registered with a newer state schema than this instance declares; keeping it"
                       context name)
            false)
        (throw (ex-info (str "projection " name "'s schema isn't backwards compatible with the stored one: "
                             (str/join ", " (map (fn [{:keys [field reason]}]
                                                   (str (when field (str "field " field ": "))
                                                        (clojure.core/name reason)))
                                                 (schema/incompatibilities (:schema row) schema-text))))
                        {:skilj/error :schema-incompatible :projection name
                         :incompatibilities (schema/incompatibilities (:schema row) schema-text)})))

      :else
      (let [schema-changed (not= schema-text (:schema row))
            changed-types (into (remove stored-consumes consumes) (remove consumes stored-consumes))
            rebuild? (or schema-changed
                         (has-events-of? tx context changed-types)
                         (and (not (:sync row)) sync))
            readers-or-version-changed (or (not= owner-tag-key (:owner_tag_key row))
                                           (not= requires-capability (:requires_capability row))
                                           (and app-version (not= app-version (:registered_by_version row))))]
        (if rebuild?
          (let [staged {:schema schema-text
                        :schema-version (cond-> (:schema_version row) schema-changed inc)
                        :sync sync
                        :consumes (into (sorted-set) consumes)}
                pending (:pending (projections/rebuilds tx context name))
                restage? (not= staged (select-keys pending [:schema :schema-version :sync :consumes]))]
            (when restage?
              (projections/upsert-rebuild! tx context name "pending" staged)
              (log/warnf (str "skilj: projection %s/%s changed in a way its content can't follow; a rebuild"
                              " is staged, and the live projection %s until it is promoted."
                              " Start it with skilj.core/rebuild-projection!.")
                         context name
                         (if (:live-fold-compatible p) "keeps folding" "pauses")))
            (when readers-or-version-changed
              (update-live-projection! tx context p app-version nil))
            (boolean (or restage? readers-or-version-changed)))
          (let [trivial? (or (not= sync (:sync row)) (not= consumes stored-consumes))]
            (when (or trivial? readers-or-version-changed)
              (update-live-projection! tx context p app-version
                                       (when trivial? {:sync sync :consumes consumes})))
            (boolean (or trivial? readers-or-version-changed))))))))

(defn unregistered-event-types
  "Which of `names` the bounded context has no event type of, in order.
  skilj's startup skips a projection consuming one (`skipped_no_access`):
  nothing declares it, so nothing it folds can be written yet."
  [connectable context names]
  (let [stored (into #{} (map :name)
                     (db/query connectable [(str "SELECT name FROM " (db/schema-ident context)
                                                 ".event_types WHERE name = ANY(?::text[])")
                                            (into-array String names)]))]
    (vec (remove stored (sort names)))))

(declare event-types)

(defn private-fields-consumed
  "Every `[event-type field]` among the stored event types a projection
  consuming `consumes` folds in plaintext - skilj's `private_fields_consumed`
  (docs/architecture.md §177): private fields are redacted when an event is
  read, not before a projection folds it."
  [connectable context consumes]
  (let [consumes (distinct (seq consumes))
        types (event-types connectable context consumes)]
    (vec (for [t consumes
               :let [et (get types t)]
               :when et
               {:keys [field]} (decl/private-fields-of (:private_fields et))]
           [t field]))))

(defn- report-private-fields!
  "skilj's `ReportPrivateFieldProjections`: startup reports a projection
  whose consumed event types have private fields, since whatever of them it
  keeps in its state every reader of the projection sees. It changes
  nothing."
  [connectable context {:keys [name consumes requires-capability]}]
  (when-let [private (seq (private-fields-consumed connectable context consumes))]
    (log/warnf (str "skilj: projection %s/%s consumes event types with private fields (%s) - they reach its"
                    " fold unredacted, and anything of them it keeps in its state is visible to every reader of"
                    " the projection, whatever their private-field grants (requires capability: %s). Leave them"
                    " out of the state, or gate the projection with :requires-capability")
               context name (str/join ", " (map (fn [[t f]] (str t "." f)) private))
               (or requires-capability "none"))))

(defn- check-active!
  "Startup registers into an active bounded context only, as skilj's
  reconciliation does (`require_active_bounded_context`): an archived one
  refuses its first declaration, unchanged ones too."
  [connectable context event-types command-types projections]
  (when-let [[kind name] (first (concat (map #(vector :event-type (:name %)) event-types)
                                        (map #(vector :command-type (:name %)) command-types)
                                        (map #(vector :projection (:name %)) projections)))]
    (let [{:keys [status]} (db/query-one connectable ["SELECT status FROM bounded_contexts WHERE name = ?" context])]
      (when (and status (not= "active" status))
        (throw (ex-info (str (decl/label kind) " " name " in bounded context " context ": "
                             (errors/message "bounded_context_archived"))
                        {:skilj/error :bounded-context-archived :bounded-context context :name name}))))))

(defn register-context!
  "Registers everything a bounded context definition declares, in one
  transaction. Returns true when anything changed."
  [ds context {:keys [event-types command-types projections retractions doubts] :as definition} app-version]
  (doseq [{:keys [name owner-tag-key]} event-types
          :when owner-tag-key]
    (when (true? retractions)
      (throw (ex-info (str "bounded context " context ": event type " name " is scoped by an owner tag, so its"
                           " retractions must be too; use retractions_owned_by instead of retractions"
                           " (:retractions \"<owner tag key>\")")
                      {:skilj/error :retraction-conflict :bounded-context context})))
    (when (true? doubts)
      (throw (ex-info (str "bounded context " context ": event type " name " is scoped by an owner tag, so its"
                           " doubts must be too; use doubts_owned_by instead of doubts (:doubts \"<owner tag key>\")")
                      {:skilj/error :retraction-conflict :bounded-context context}))))
  (doseq [{:keys [name schema]} event-types
          :when (stances/stance-types name)]
    (when-not (= (json/read-str (get @stances/reserved-schemas name)) (json/read-str (schema/schema-text schema)))
      (throw (ex-info (str name " is one of skilj's built-in event types; rename your type, or declare"
                           " :retractions/:doubts on the bounded context so skilj-clj registers the built-in one")
                      {:skilj/error :reserved-event-type-name :bounded-context context}))))
  ;; skilj adds the column the first time an instance registers there
  ;; (§104); a context an older skilj made and the upgrade patched lacks it.
  (upgrade/ensure-registration-version-columns! ds context)
  (let [event-types (concat event-types (stances/declarations definition))
        changed (jdbc/with-transaction [tx ds]
                  (check-active! tx context event-types command-types projections)
                  (let [results (doall
                                 (concat
                                  (for [d event-types] (register-event-type! tx context d app-version))
                                  (for [d command-types] (register-command-type! tx context d app-version))
                                  (for [d projections]
                                    (if-let [missing (seq (unregistered-event-types tx context (:consumes d)))]
                                      (do (log/warnf (str "skilj: projection %s/%s consumes event types %s, which are"
                                                          " neither declared nor registered in its bounded context;"
                                                          " skipping it")
                                                     context (:name d) (vec missing))
                                          false)
                                      (do (report-private-fields! tx context d)
                                          (register-projection! tx context d app-version))))))]
                    (boolean (some true? results))))]
    (when changed (db/notify-registration-changed! ds))
    changed))

(defn command-type [connectable context name]
  (db/query-one connectable [(str "SELECT " type-columns " FROM "
                                  (db/schema-ident context) ".command_types WHERE name = ?") name]))

(defn event-types [connectable context names]
  (into {} (map (juxt :name identity))
        (db/query connectable [(str "SELECT " type-columns " FROM "
                                    (db/schema-ident context) ".event_types WHERE name = ANY(?::text[])")
                               (into-array String names)])))
