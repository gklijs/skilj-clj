(ns skilj.schema
  "Payload validation against a registered type's JSON Schema (draft 2020-12,
  what skilj registers), as skilj checks every payload it writes."
  (:require [skilj.json :as json])
  (:import (com.networknt.schema InputFormat JsonSchema JsonSchemaFactory SchemaLocation
                                 SpecVersion$VersionFlag ValidationMessage)))

(def ^:private factory (JsonSchemaFactory/getInstance SpecVersion$VersionFlag/V202012))
(def ^:private compiled (atom {}))

(defn schema-text
  "A schema given as a map or as JSON text, as the text stored with the type.
  Text is kept verbatim; a map is written as compact, sorted JSON."
  ^String [schema]
  (if (string? schema) schema (json/write-str schema)))

(defn- compile-schema ^JsonSchema [^String text]
  (or (get @compiled text)
      (let [s (.getSchema factory text)]
        (swap! compiled assoc text s)
        s)))

(defn errors
  "Why `payload-json` doesn't match `schema-text`, empty when it does."
  [^String schema-text ^String payload-json]
  (mapv #(.getMessage ^ValidationMessage %)
        (.validate (compile-schema schema-text) payload-json InputFormat/JSON)))

(def ^:private meta-schemas
  "The drafts skilj's `jsonschema` crate knows, by `$schema` (with and
  without the trailing `#`), as [version meta-schema location]."
  (into {}
        (mapcat (fn [[uri flag]] [[uri [flag uri]] [(str uri "#") [flag uri]]]))
        {"https://json-schema.org/draft/2020-12/schema" SpecVersion$VersionFlag/V202012
         "https://json-schema.org/draft/2019-09/schema" SpecVersion$VersionFlag/V201909
         "http://json-schema.org/draft-07/schema" SpecVersion$VersionFlag/V7
         "http://json-schema.org/draft-06/schema" SpecVersion$VersionFlag/V6
         "http://json-schema.org/draft-04/schema" SpecVersion$VersionFlag/V4}))

(def ^:private meta-validators (atom {}))

(defn- meta-validator ^JsonSchema [[flag uri]]
  (or (get @meta-validators uri)
      (let [v (.getSchema (JsonSchemaFactory/getInstance flag) (SchemaLocation/of uri))]
        (swap! meta-validators assoc uri v)
        v)))

(defn valid-schema?
  "skilj's `valid_schema`: JSON that `jsonschema::validator_for` accepts -
  an object or boolean valid against the meta-schema of the draft its
  `$schema` names (2020-12 when it names none)."
  [schema]
  (let [text (schema-text schema)
        parsed (try (json/read-str text) (catch Exception _ ::invalid))]
    (cond
      (boolean? parsed) true
      (not (map? parsed)) false
      :else (let [declared (get parsed "$schema")
                  meta (if (nil? declared)
                         (meta-schemas "https://json-schema.org/draft/2020-12/schema")
                         (meta-schemas declared))]
              (boolean
               (and meta
                    (empty? (.validate (meta-validator meta) text InputFormat/JSON))
                    (try (compile-schema text) true (catch Exception _ false))))))))

;; --- backwards compatibility --------------------------------------------------

(defn- properties [text]
  (let [p (get (try (json/read-str text) (catch Exception _ nil)) "properties")]
    (when (map? p) p)))

(defn- required [text]
  (let [r (get (try (json/read-str text) (catch Exception _ nil)) "required")]
    (if (sequential? r) (set (filter string? r)) #{})))

(defn incompatibilities
  "Every way `new-text` breaks skilj's schema evolution contract against
  `existing-text` (skilj's `schema_incompatibilities`): a declared field is
  permanent, its `type` never changes, requiredness may only loosen, and a
  newly added field is optional. Only the top-level `properties` and
  `required` are compared. The existing schema's fields come first, each
  group in key order. Empty when the change is compatible."
  [existing-text new-text]
  (if (= existing-text new-text)
    []
    (let [old-props (properties existing-text)
          new-props (properties new-text)]
      (if (or (nil? old-props) (nil? new-props))
        [{:field nil :reason :unreadable-schema}]
        (let [old-req (required existing-text)
              new-req (required new-text)
              ;; serde_json's map is sorted, so skilj reports fields in key order
              old-fields (sort (keys old-props))]
          (into (vec (mapcat (fn [field]
                               (if-let [new-def (get new-props field)]
                                 (cond-> []
                                   (not= (get (get old-props field) "type") (get new-def "type"))
                                   (conj {:field field :reason :type-changed})
                                   (and (not (old-req field)) (new-req field))
                                   (conj {:field field :reason :became-required}))
                                 [{:field field :reason :removed}]))
                             old-fields))
                (for [field (sort (keys new-props))
                      :when (and (not (contains? old-props field)) (new-req field))]
                  {:field field :reason :new-required-field})))))))

(defn backwards-compatible?
  "skilj's `schema_is_backwards_compatible`."
  [existing-text new-text]
  (empty? (incompatibilities existing-text new-text)))
