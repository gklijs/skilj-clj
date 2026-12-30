(ns skilj.fields
  "skilj's checks of the fields a type declares against its JSON Schema's
  top-level properties (and their `definitions`): tag mappings, the owner
  tag key, sensitive and private fields - `resolve_field_kind`,
  `valid_tag_mappings`, `valid_sensitive_fields`, `valid_private_fields`.
  Fields are maps with keyword keys (`:field`, `:subject-field`, `:kind` as
  \"own\", \"capability\" or \"addressed\", `:capability`,
  `:addressee-field`); `parsed` is the schema as parsed JSON."
  (:require [clojure.string :as str]
            [skilj.json :as json]))

(defn schema-map [text] (try (json/read-str text) (catch Exception _ nil)))

(defn type-name [t]
  (cond (string? t) t
        (sequential? t) (first (filter #(and (string? %) (not= "null" %)) t))))

(def max-ref-depth 8)

(def ^:private definitions-prefix "#/definitions/")

(defn ref-definition-name
  "The unescaped definition name from a local `#/definitions/<name>` `$ref`
  pointer, or nil if `ref` is not a string naming a single segment under
  `#/definitions/`. Applies RFC 6901 unescaping (`~1` before `~0`)."
  [ref]
  (when (and (string? ref) (str/starts-with? ref definitions-prefix))
    (let [escaped (subs ref (count definitions-prefix))]
      (when (and (pos? (count escaped)) (not (str/includes? escaped "/")))
        (-> escaped
            (str/replace "~1" "/")
            (str/replace "~0" "~"))))))

(defn classify
  "skilj's `classify`: `{:scalar type}`, `:list` or nil (`FieldKind::Other`),
  following fewer than `max-ref-depth` local `#/definitions/` `$ref` hops."
  ([field-schema definitions] (classify field-schema definitions 0))
  ([field-schema definitions depth]
   (when (and (< depth max-ref-depth) (map? field-schema))
     (if (contains? field-schema "$ref")
       (when (map? definitions)
         (when-let [def-name (ref-definition-name (get field-schema "$ref"))]
           (when-let [target (get definitions def-name)]
             (classify target definitions (inc depth)))))
       (let [t (type-name (get field-schema "type"))]
         (cond
           (#{"string" "integer" "number" "boolean"} t) {:scalar t}
           (= "array" t) (when (#{"string" "integer" "number" "boolean"}
                                (type-name (get-in field-schema ["items" "type"])))
                           :list)))))))

(defn field-kind
  "skilj's `resolve_field_kind`: the kind of a (possibly dotted) field, nil
  when it doesn't resolve to a scalar or a list of scalars."
  [parsed field]
  (let [properties (get parsed "properties")
        definitions (let [d (get parsed "definitions")] (when (map? d) d))]
    (when (map? properties)
      (let [[outer inner] (str/split field #"\." 2)
            resolved (if inner
                       (when (map? definitions)
                         (when-let [def-name (ref-definition-name (get-in properties [outer "$ref"]))]
                           (get-in definitions [def-name "properties" inner])))
                       (get properties field))]
        (when resolved (classify resolved definitions 0))))))

(defn has-properties? [parsed] (map? (get parsed "properties")))

(defn valid-tag-mappings? [parsed mappings]
  (or (empty? mappings)
      (and (has-properties? parsed) (every? #(field-kind parsed (:field %)) mappings))))

(defn valid-owner-tag-key? [mappings owner]
  (or (nil? owner) (some #(= owner (:key %)) mappings)))

(defn valid-sensitive-fields? [parsed fields]
  (or (empty? fields)
      (and (has-properties? parsed)
           (every? (fn [{:keys [field subject-field]}]
                     (and (= "string" (:scalar (field-kind parsed field)))
                          (field-kind parsed subject-field)))
                   fields))))

(defn sensitive-field-conflict?
  "skilj's `sensitive_sensitive_field_conflict`: a sensitive field whose
  subject field is any sensitive field's field (its own too), or two entries
  for one field. Encrypting either would read a subject from ciphertext or
  encrypt a value twice."
  [fields]
  (boolean (some (fn [{:keys [field subject-field]}]
                   (or (some #(= subject-field (:field %)) fields)
                       (< 1 (count (filter #(= field (:field %)) fields)))))
                 fields)))

(defn valid-capability-name? [s]
  (boolean (and s (<= 1 (alength (.getBytes ^String s "UTF-8")) 64) (re-matches #"[a-z0-9_-]+" s))))

(defn valid-private-fields?
  "skilj's `valid_private_fields_with_blobs`: a declared blob field counts
  as a field too - it holds a reference, and a private one redacts to null."
  ([parsed fields] (valid-private-fields? parsed fields []))
  ([parsed fields blob-fields]
  (or (empty? fields)
      (and (has-properties? parsed)
           (every? (fn [{:keys [field kind capability addressee-field]}]
                     (and (or (field-kind parsed field) (some #(= field (:field %)) blob-fields))
                          (case kind
                            "own" (and (nil? capability) (nil? addressee-field))
                            "capability" (and (valid-capability-name? capability) (nil? addressee-field))
                            "addressed" (and (nil? capability) addressee-field
                                             (some? (field-kind parsed addressee-field))))))
                   fields)))))

