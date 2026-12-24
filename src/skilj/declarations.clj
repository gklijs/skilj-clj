(ns skilj.declarations
  "What registration refuses about a declared event or command type: every
  problem, in skilj's order, with the fields it names (skilj-core's
  `registration_checks`, docs/architecture.md §259). Startup refuses with the
  first; `skilj.doctor` reports each.

  A declaration here is skilj-clj's own: `{:name :schema :tag-mappings
  :owner-tag-key :sensitive-fields :private-fields :blob-fields}`, and for an
  event type `:schedule` and `:missed-occurrence-policy`. A stored type is a
  row of skilj's `event_types` or `command_types` table, its jsonb columns as
  text."
  (:require [clojure.string :as str]
            [skilj.blobs :as blobs]
            [skilj.errors :as errors]
            [skilj.fields :as fields]
            [skilj.json :as json]
            [skilj.schema :as schema]
            [skilj.stances :as stances]))

;; --- the shapes compared ----------------------------------------------------------

(defn- json-array [s] (or (some-> s json/read-str) []))

(defn sensitive-fields-of
  "A stored `sensitive_fields` column as declarations name them."
  [text]
  (mapv (fn [m] {:field (get m "field") :subject-key (get m "subject_key") :subject-field (get m "subject_field")})
        (json-array text)))

(defn private-fields-of
  "A stored `private_fields` column as declarations name them."
  [text]
  (mapv (fn [m] {:field (get m "field") :kind (some-> (get m "kind") keyword)
                 :capability (get m "capability") :addressee-field (get m "addressee_field")})
        (json-array text)))

(defn tag-mappings-of
  "A stored `tag_mappings` column as declarations name them."
  [text]
  (mapv (fn [m] {:key (get m "key") :field (get m "field") :blind (boolean (get m "blind"))})
        (json-array text)))

(defn stored-shape
  "What the checks compare a declaration with in a stored row (`schema`,
  `tag_mappings` and `blob_fields` as text)."
  [row]
  (when row
    {:schema (:schema row)
     :tag-mappings (tag-mappings-of (:tag_mappings row))
     :blob-fields (blobs/fields-of (:blob_fields row))}))

;; --- skilj's §102: what startup keeps of a stored type ----------------------------

(defn keep-stored-protections
  "skilj's `keep_stored_protections` (§102, `ReconcileEventTypeAtStartup`):
  the declaration with every stored sensitive or private field it declares
  nothing for at that path added back, and the stored owner tag key when it
  names none. Startup never removes a protection: an older instance would
  otherwise store a newer one's sensitive field in plaintext, show its
  private field, or turn its owner scoping off. `[declaration kept?]`."
  [definition row]
  (if (nil? row)
    [definition false]
    (let [ours-sensitive (vec (:sensitive-fields definition))
          ours-private (vec (:private-fields definition))
          sensitive (into ours-sensitive
                          (remove (fn [s] (some #(= (:field s) (:field %)) ours-sensitive)))
                          (sensitive-fields-of (:sensitive_fields row)))
          private (into ours-private
                        (remove (fn [p] (some #(= (:field p) (:field %)) ours-private)))
                        (private-fields-of (:private_fields row)))
          owner (or (:owner-tag-key definition) (:owner_tag_key row))
          kept? (or (not= (count sensitive) (count ours-sensitive))
                    (not= (count private) (count ours-private))
                    (not= owner (:owner-tag-key definition)))]
      [(assoc definition :sensitive-fields sensitive :private-fields private :owner-tag-key owner) kept?])))

;; --- the problems -----------------------------------------------------------------

(defn incompatibility-text
  "A schema incompatibility as skilj writes it: `field amount: type changed`."
  [{:keys [field reason]}]
  (str (when field (str "field " field ": ")) (str/replace (name reason) "-" " ")))

(defn- problem
  "One problem: skilj's `code`, the message its error gives, the fields it
  names, and the detail where the error alone doesn't say."
  ([code fields] (problem code fields nil))
  ([code fields detail]
   {:code code :message (errors/message code) :fields (vec fields) :detail detail :blob? false}))

(defn- blob-problem [e fields]
  {:code (errors/code-string (:skilj/error (ex-data e))) :message (ex-message e)
   :fields (vec fields) :detail nil :blob? true})

(defn- private-kind [p] (update p :kind #(some-> % name)))

(defn- valid-blind-tag-mappings?
  "skilj's `valid_blind_tag_mappings`: a blind mapping is never the owner tag
  key nor on a scheduled type, and every mapping of its key is blind."
  [mappings owner scheduled?]
  (every? (fn [m] (and (not scheduled?) (not= owner (:key m))
                       (every? #(or (not= (:key %) (:key m)) (:blind %)) mappings)))
          (filter :blind mappings)))

(defn- blind-unchanged?
  "skilj's `blind_unchanged`: every key `existing` maps keeps its blindness."
  [existing new]
  (every? (fn [m] (every? #(= (boolean (:blind %)) (boolean (:blind m)))
                          (filter #(= (:key m) (:key %)) new)))
          existing))

(defn- stored-problems
  "skilj's `stored_problems`: one schema_incompatible per incompatibility,
  then the dropped tag keys, then the keys whose blindness changed."
  [schema-text mappings stored]
  (concat
   (for [i (schema/incompatibilities (:schema stored) schema-text)]
     (problem "schema_incompatible" (if (:field i) [(:field i)] []) (incompatibility-text i)))
   (let [dropped (keep #(when-not (some (fn [n] (= (:key n) (:key %))) mappings) (:key %))
                       (:tag-mappings stored))]
     (when (seq dropped) [(problem "tag_mapping_key_dropped" dropped)]))
   (let [changed (keep #(when-not (blind-unchanged? [%] mappings) (:key %)) (:tag-mappings stored))]
     (when (seq changed) [(problem "blind_tag_mismatch" changed)]))))

(defn problems
  "Every problem registration refuses `declared` for, against the stored
  type (`stored-shape`, nil for a new one), in skilj's order: the first is
  the error registration gives, and none means it accepts the declaration
  (`event_type_declaration_problems`, `command_type_declaration_problems`).
  `kind` is :event-type or :command-type. An invalid schema suppresses only
  the checks that read it. Each problem is `{:code :message :fields :detail
  :blob?}`; `:blob?` marks one skilj's builder refuses before registering
  anything, as invalid_blob_field."
  [kind declared stored]
  (let [{:keys [name tag-mappings owner-tag-key sensitive-fields blob-fields]} declared
        private-fields (mapv private-kind (:private-fields declared))
        schema-text (schema/schema-text (:schema declared))
        parsed (fields/schema-map schema-text)
        schema-ok (schema/valid-schema? schema-text)
        event? (= :event-type kind)
        scheduled? (and event? (some? (:schedule declared)))
        incomplete? (and scheduled? (nil? (:missed-occurrence-policy declared)))
        bad (fn [code xs ok? field] (let [bad (keep #(when-not (ok? %) (field %)) xs)]
                                      (when (seq bad) [(problem code bad)])))]
    (vec
     (concat
      (when-not schema-ok [(problem "invalid_schema" [])])
      (when (and schema-ok event?)
        (when-let [reserved (get @stances/reserved-schemas name)]
          (when (not= (json/read-str reserved) parsed)
            [(problem "reserved_event_type_name" [])])))
      (when schema-ok
        (bad "invalid_tag_mapping" tag-mappings #(fields/valid-tag-mappings? parsed [%]) :field))
      (when-not (fields/valid-owner-tag-key? tag-mappings owner-tag-key)
        [(problem "invalid_owner_tag_key" (if owner-tag-key [owner-tag-key] []))])
      (when schema-ok
        (bad "invalid_sensitive_field" sensitive-fields #(fields/valid-sensitive-fields? parsed [%]) :field))
      (bad "sensitive_field_subject_alias" sensitive-fields
           (fn [s] (not (or (some #(= (:subject-field s) (:field %)) sensitive-fields)
                            (< 1 (count (filter #(= (:field s) (:field %)) sensitive-fields))))))
           :field)
      (bad "subject_key_reserved" sensitive-fields #(not= "secret" (:subject-key %)) :field)
      (when schema-ok
        (bad "invalid_private_field" private-fields #(fields/valid-private-fields? parsed [%] blob-fields) :field))
      (for [[e fs] (blobs/problems (when schema-ok schema-text) blob-fields sensitive-fields)]
        (blob-problem e fs))
      (when stored
        (let [changed (keep #(when-not (blobs/subjects-unchanged? [%] blob-fields) (:field %))
                            (:blob-fields stored))]
          (when (seq changed) [(blob-problem @blobs/subject-changed-error changed)])))
      (let [overlapping (keep #(when (and (not (:blind %)) (some (fn [s] (= (:field s) (:field %))) sensitive-fields))
                                 (:field %))
                              tag-mappings)]
        (when (seq overlapping) [(problem "sensitive_field_tag_overlap" overlapping)]))
      (let [overlapping (concat (keep #(when (and (not (:blind %)) (some (fn [p] (= (:field p) (:field %))) private-fields))
                                         (:field %))
                                      tag-mappings)
                                (keep #(when (some (fn [p] (= (:field p) (:field %))) private-fields) (:field %))
                                      sensitive-fields))]
        (when (seq overlapping) [(problem "private_field_overlap" overlapping)]))
      (when incomplete? [(problem "missing_schedule_or_policy" [])])
      (when-not (valid-blind-tag-mappings? tag-mappings owner-tag-key scheduled?)
        [(problem "invalid_blind_tag_mapping"
                  (into (sorted-set)
                        (keep #(when (and (:blind %)
                                          (not (valid-blind-tag-mappings? (filter (fn [n] (= (:key n) (:key %))) tag-mappings)
                                                                          owner-tag-key scheduled?)))
                                 (:key %)))
                        tag-mappings))])
      (when stored
        ;; The tag-key checks read no schema: against the stored schema
        ;; itself, the schema check finds nothing.
        (stored-problems (if schema-ok schema-text (:schema stored)) tag-mappings stored))))))

(defn label
  "A registration kind in a message: `event type`."
  [kind]
  (case kind
    (:event-type "event_type") "event type"
    (:command-type "command_type") "command type"
    (:projection "projection") "projection"
    (:snapshot "snapshot") "snapshot"
    "blind tag"))

(defn problem-message
  "What skilj says about one problem of `kind` `name` in bounded context
  `bc` (doctor's `problem_finding`): a blob field's as skilj's builder words
  it, any other with the type named, and its detail after."
  [{:keys [message detail blob?]} bc kind name]
  (cond-> (if blob?
            (errors/message "invalid_blob_field"
                            {"0" (str (label kind) " " (json/write-ordered name) " in bounded context "
                                      (json/write-ordered bc) ": " message)})
            (str (label kind) " " name " in bounded context " bc ": " message))
    detail (str ": " detail)))

(defn problem-code
  "The code skilj gives a problem: a blob field's is invalid_blob_field, as
  skilj's builder wraps it."
  [{:keys [code blob?]}]
  (if blob? "invalid_blob_field" code))

(defn refusal
  "The ex-info startup refuses a declaration with, for its first problem."
  [p bc kind name]
  (let [code (problem-code p)]
    (ex-info (problem-message p bc kind name)
             {:skilj/error (errors/code-keyword code) :bounded-context bc :name name :fields (:fields p)})))
