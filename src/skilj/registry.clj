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
            [skilj.cron :as cron]
            [skilj.db :as db]
            [skilj.fields :as fields]
            [skilj.ids :as ids]
            [skilj.json :as json]
            [skilj.projections :as projections]
            [skilj.query :as q]
            [skilj.schema :as schema]
            [skilj.blind :as blind]
            [skilj.blobs :as blobs]
            [skilj.scoping-tags :as scoping]
            [skilj.stances :as stances]))

(defn- json-array [s] (or (json/read-str s) []))

(def ^:private type-columns
  "name, schema, schema_version, owner_tag_key, registered_by_version,
   tag_mappings::text AS tag_mappings, sensitive_fields::text AS sensitive_fields,
   private_fields::text AS private_fields, blob_fields::text AS blob_fields")

(defn- check-sensitive-fields!
  "skilj's checks on a declaration's sensitive fields: each a string field
  of the schema with a subject field it declares too (`valid_sensitive_fields`),
  none under the reserved subject key, and none also mapped as a plain tag."
  [kind {:keys [name schema tag-mappings sensitive-fields]}]
  (let [refuse (fn [error msg] (throw (ex-info (str kind " " name " " msg) {:skilj/error error :name name})))
        parsed (json/read-str (schema/schema-text schema))
        properties (get parsed "properties")
        definitions (get parsed "definitions")
        resolve (fn [field]
                  (if-let [[_ outer inner] (re-matches #"([^.]*)\.(.*)" field)]
                    (let [ref (get-in properties [outer "$ref"])]
                      (when (string? ref) (get-in definitions [(last (str/split ref #"/")) "properties" inner])))
                    (get properties field)))
        scalar-type (fn [field-schema]
                      (loop [sch field-schema depth 0]
                        (when (and (map? sch) (< depth 8))
                          (if-let [ref (get sch "$ref")]
                            (recur (get definitions (last (str/split ref #"/"))) (inc depth))
                            (let [t (get sch "type")
                                  t (if (sequential? t) (first (remove #{"null"} t)) t)]
                              (cond (#{"string" "integer" "number" "boolean"} t) t
                                    (and (= "array" t)
                                         (#{"string" "integer" "number" "boolean"}
                                          (let [it (get-in sch ["items" "type"])] (if (sequential? it) (first (remove #{"null"} it)) it))))
                                    "list"))))))]
    (doseq [{:keys [field subject-key subject-field] :as f} sensitive-fields]
      (when-not (and (string? field) (string? subject-key) (string? subject-field))
        (refuse :invalid-sensitive-field (str "has a sensitive field without :field, :subject-key and :subject-field: " (pr-str f))))
      (when-not (and (map? properties)
                     (= "string" (some-> (resolve field) scalar-type))
                     (some-> (resolve subject-field) scalar-type))
        (refuse :invalid-sensitive-field
                (str "declares sensitive field " field " (subject " subject-field
                     "), which isn't a string field of its schema with a subject field the schema declares")))
      (when (= "secret" subject-key)
        (refuse :reserved-subject-key "uses the reserved subject key \"secret\""))
      ;; A blind mapping may name a sensitive field: its tag is a hash.
      (when (some #(and (not (:blind %)) (= field (:field %))) tag-mappings)
        (refuse :sensitive-field-tag-overlap (str "maps sensitive field " field " as a tag, which would store it in the clear"))))
    (when (fields/sensitive-field-conflict? sensitive-fields)
      (refuse :sensitive-field-subject-alias
              (str "declares a sensitive field whose :subject-field is a sensitive field, or one field twice;"
                   " use a field that isn't sensitive as the subject")))))

(defn private-fields-json
  "A declaration's private fields as skilj stores them."
  [private-fields]
  (mapv (fn [{:keys [field kind capability addressee-field]}]
          {"field" field "kind" (some-> kind clojure.core/name) "capability" capability "addressee_field" addressee-field})
        private-fields))

(defn- check-private-fields!
  "skilj's checks on a declaration's private fields: each a field of the
  schema, with a capability for `:capability` and an addressee field for
  `:addressed` (`valid_private_fields`), and none also a tag mapping or a
  sensitive field."
  [kind {:keys [name schema tag-mappings sensitive-fields private-fields blob-fields]}]
  (when (seq private-fields)
    (let [parsed (fields/schema-map (schema/schema-text schema))
          as-strings (mapv #(update % :kind (fn [k] (some-> k clojure.core/name))) private-fields)]
      (when-not (and (every? #(#{:own :capability :addressed} (:kind %)) private-fields)
                     (fields/valid-private-fields? parsed as-strings blob-fields))
        (throw (ex-info (str kind " " name " declares a private field that names a field the schema doesn't declare,"
                             " or whose :capability/:addressee-field doesn't match its :kind (:own, :capability or"
                             " :addressed)")
                        {:skilj/error :invalid-private-field :name name})))
      (when (some (fn [{:keys [field]}] (or (some #(and (not (:blind %)) (= field (:field %))) tag-mappings)
                                            (some #(= field (:field %)) sensitive-fields)))
                  private-fields)
        (throw (ex-info (str kind " " name ": a private field may not also be a tag mapping or a sensitive field")
                        {:skilj/error :private-field-overlap :name name}))))))

(defn- check-definition! [kind {:keys [name schema tag-mappings]}]
  (when-not (and (string? name) (seq name))
    (throw (ex-info (str kind " needs a :name") {:skilj/error :invalid-registration})))
  (when-not (schema/valid-schema? schema)
    (throw (ex-info (str kind " " name " has no valid JSON Schema")
                    {:skilj/error :invalid-schema :name name})))
  (doseq [m tag-mappings]
    (when-not (and (string? (:key m)) (string? (:field m)))
      (throw (ex-info (str kind " " name ": a tag mapping needs a string :key and :field")
                      {:skilj/error :invalid-registration :name name :mapping m})))))

(defn check-blind-mappings!
  "skilj's blind tag checks on a type's tag mappings (§205): a blind mapping
  is never the owner tag key nor on a scheduled type, and every mapping of
  one key is blind or none is (`valid_blind_tag_mappings`); and each mapping
  is blind exactly when the bounded context stores a blind tag for its key
  (`check_blind_tag_mappings`), so a type can't store in the clear what
  another hashes. `existing` is the stored mappings (parsed JSON), whose
  keys keep their blindness."
  [connectable context tag-mappings owner-tag-key scheduled? existing]
  (let [fail (fn [code msg] (throw (ex-info msg {:skilj/error code})))]
    (when-not (every? (fn [m] (and (not scheduled?) (not= owner-tag-key (:key m))
                                   (every? #(or (not= (:key %) (:key m)) (:blind %)) tag-mappings)))
                      (filter :blind tag-mappings))
      (fail :invalid-blind-tag-mapping "a blind tag mapping may not be the owner_tag_key, nor belong to a scheduled type"))
    (let [mismatch (str "a tag key is blind in one registration of this bounded context and plain in another, "
                        "or has no BlindTag declared")]
      (when-not (every? (fn [m] (every? #(= (boolean (get m "blind")) (boolean (:blind %)))
                                        (filter #(= (get m "key") (:key %)) tag-mappings)))
                        existing)
        (fail :blind-tag-mismatch mismatch))
      (when (seq tag-mappings)
        (let [stored (blind/stored-keys connectable context)]
          (when-not (every? #(= (boolean (:blind %)) (contains? stored (:key %))) tag-mappings)
            (fail :blind-tag-mismatch mismatch)))))))

(defn- skip-for-version?
  "Whether a newer application version registered the row, which an older
  one leaves alone (skilj's `registered_by_version`, §104)."
  [row version table name]
  (when (and version (:registered_by_version row) (> (:registered_by_version row) version))
    (log/warnf "skilj: %s %s was registered by application version %d, newer than %d; leaving it"
               table name (:registered_by_version row) version)
    true))

(defn- check-blob-fields!
  "skilj's checks on a declaration's blob fields (`validate_blob_fields`),
  and that re-registration keeps each stored subject (`stored` the stored
  blob fields)."
  [kind {:keys [name schema blob-fields sensitive-fields]} stored]
  (let [named (fn [e] (ex-info (str kind " " name ": " (ex-message e)) (assoc (ex-data e) :name name)))]
    (when-let [[e] (first (blobs/problems (schema/schema-text schema) blob-fields sensitive-fields))]
      (throw (named e)))
    (when-not (blobs/subjects-unchanged? stored blob-fields)
      (throw (named @blobs/subject-changed-error)))))

(defn- refusal [kind name msg data]
  (ex-info (str kind " " name " " msg) (assoc data :name name)))

(defn- evolution-problem
  "Why re-registering `row` with `schema-text` and `mappings` (parsed JSON)
  isn't allowed: the schema must stay backwards compatible, and tag mapping
  keys are additive-only (skilj's RegisterEventType/RegisterCommandType).
  nil when it is allowed."
  [kind name row schema-text mappings]
  (let [incompatible (schema/incompatibilities (:schema row) schema-text)
        new-keys (set (map #(get % "key") mappings))
        dropped (remove new-keys (distinct (map #(get % "key") (json-array (:tag_mappings row)))))]
    (cond
      (seq incompatible)
      (refusal kind name (str "has a schema that isn't backwards compatible with the stored one: "
                              (str/join ", " (map (fn [{:keys [field reason]}]
                                                    (str (when field (str "field " field ": "))
                                                         (clojure.core/name reason)))
                                                  incompatible)))
               {:skilj/error :schema-incompatible :incompatibilities incompatible})
      (seq dropped)
      (refusal kind name (str "drops tag mapping keys " (vec dropped)
                              ", which its stored events carry; keys are additive-only")
               {:skilj/error :tag-mapping-key-dropped :dropped (vec dropped)}))))

(defn- older-than-stored?
  "Whether `row` is a compatible evolution of what this instance declares, so
  the declaration is only older: a newer instance registered the row."
  [row schema-text mappings]
  (and (schema/backwards-compatible? schema-text (:schema row))
       (let [stored-keys (set (map #(get % "key") (json-array (:tag_mappings row))))]
         (every? stored-keys (map #(get % "key") mappings)))))

(defn rederive-tags!
  "After a registration of an event or command type wrote its tag mappings
  (`previous` nil for a new type): skilj's re-derivation of the scoping tags
  of its pending proposals and parked deliveries."
  [tx context table name previous mappings mappings-text]
  (when (scoping/needs-rederive? previous mappings)
    (if (= "event_types" table)
      (scoping/rederive-event-type! tx context name mappings-text)
      (scoping/rederive-command-type! tx context name mappings-text))))

(defn- register-type!
  "Upserts an event or command type. Its schema version is 1 when it is
  created and goes up by one whenever its schema changes, as skilj keeps it.
  `extra` holds the table's own columns (`{column value}`). Returns true when
  it wrote anything."
  [tx context table kind {:keys [name schema tag-mappings owner-tag-key] :as definition}
   extra app-version]
  (check-definition! kind definition)
  (check-sensitive-fields! kind definition)
  (check-private-fields! kind definition)
  (let [stored-row (db/query-one tx [(str "SELECT tag_mappings::text AS m, blob_fields::text AS b FROM "
                                          (db/schema-ident context) "." table " WHERE name = ?") name])
        stored-mappings (some-> stored-row :m json-array)]
    (check-blob-fields! kind definition (blobs/fields-of (:b stored-row)))
    (try (check-blind-mappings! tx context tag-mappings owner-tag-key (some? (get extra "system_triggered_schedule"))
                                stored-mappings)
         (catch clojure.lang.ExceptionInfo e
           (throw (ex-info (str kind " " name ": " (ex-message e)) (assoc (ex-data e) :name name))))))
  (let [table-name (str (db/schema-ident context) "." table)
        schema-text (schema/schema-text schema)
        mappings-text (json/write-str (mapv q/mapping->json tag-mappings))
        mappings (json/read-str mappings-text)
        sensitive-text (json/write-str (mapv (fn [{:keys [field subject-key subject-field]}]
                                               {"field" field "subject_key" subject-key "subject_field" subject-field})
                                             (:sensitive-fields definition)))
        private-text (json/write-str (private-fields-json (:private-fields definition)))
        extra (sort-by key extra)
        row (db/query-one tx [(str "SELECT " type-columns
                                   (apply str (map #(str ", " (key %)) extra))
                                   " FROM " table-name " WHERE name = ? FOR UPDATE") name])
        ;; Startup never drops a stored blob field's subject: new bytes would
        ;; be stored in plaintext (skilj's `keep_stored_blob_subjects`).
        blob-text (json/write-str (blobs/->json (blobs/keep-stored-subjects (:blob-fields definition)
                                                                            (blobs/fields-of (:blob_fields row)))))]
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
          true)

      (skip-for-version? row app-version table name) false

      (and (= schema-text (:schema row))
           (= mappings (json/read-str (:tag_mappings row)))
           (= owner-tag-key (:owner_tag_key row))
           (= (json/read-str sensitive-text) (json-array (:sensitive_fields row)))
           (= (json/read-str private-text) (json-array (:private_fields row)))
           (= (json/read-str blob-text) (json-array (:blob_fields row)))
           (every? (fn [[column v]] (= v (get row (keyword column)))) extra)
           (or (nil? app-version) (= app-version (:registered_by_version row))))
      false

      :else
      (if-let [problem (evolution-problem kind name row schema-text mappings)]
        (if (older-than-stored? row schema-text mappings)
          (do (log/warnf "skilj: %s %s is registered with a newer definition than this instance declares; keeping it"
                         kind name)
              false)
          (throw problem))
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
            true)))))

(def missed-occurrence-policies
  "A scheduled event type's missed occurrence policy, as skilj stores it."
  {:replay-backlog "replay_backlog" :fire-once "fire_once" :skip "skip"})

(defn- check-schedule! [{:keys [name schedule missed-occurrence-policy scheduled-payload]}]
  (let [refuse (fn [msg] (throw (ex-info (str "event type " name " " msg)
                                         {:skilj/error :invalid-registration :name name})))]
    (cond
      (some? schedule)
      (do (when-not (cron/valid? schedule)
            (refuse (str "has a :schedule that isn't a valid cron expression: " (pr-str schedule))))
          (when-not (missed-occurrence-policies missed-occurrence-policy)
            (refuse (str "is scheduled, so it needs a :missed-occurrence-policy, one of "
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
        wrote (register-type! tx context "event_types" "event type" definition declared app-version)]
    (when (and wrote schedule (not (:system_triggered_allowed existing)))
      (db/execute! tx [(str "UPDATE " s ".event_types SET schedule_position = ? WHERE name = ?")
                       (ids/now) (:name definition)]))
    wrote))

(defn register-command-type!
  "Upserts a command type. `{:name :schema :tag-mappings [] :owner-tag-key
  nil :rest-trigger-allowed false}`. The decide function and consistency
  query live in code, as in skilj (Rust). Returns true when it wrote
  anything."
  [tx context {:keys [rest-trigger-allowed] :as definition} app-version]
  (register-type! tx context "command_types" "command type" definition
                  {"rest_trigger_allowed" (boolean rest-trigger-allowed)} app-version))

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
  (when-not (and (string? name) (fn? project) (seq consumes))
    (throw (ex-info "a projection needs a :name, a :project function and :consumes"
                    {:skilj/error :invalid-registration :projection name})))
  (when-not (or (nil? (:partition-count p)) (pos-int? (:partition-count p)))
    (throw (ex-info (str "projection " name "'s :partition-count must be a positive integer")
                    {:skilj/error :invalid-registration :projection name})))
  (when-not (or (nil? (:subject-key p)) (string? (:subject-key p)))
    (throw (ex-info (str "projection " name "'s :subject-key must be a string")
                    {:skilj/error :invalid-registration :projection name})))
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
  (let [event-types (concat event-types (stances/declarations definition))
        changed (jdbc/with-transaction [tx ds]
                  (let [results (doall
                                 (concat
                                  (for [d event-types] (register-event-type! tx context d app-version))
                                  (for [d command-types] (register-command-type! tx context d app-version))
                                  (for [d projections] (register-projection! tx context d app-version))))]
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
