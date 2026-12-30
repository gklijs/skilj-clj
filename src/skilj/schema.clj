(ns skilj.schema
  "Payload validation against a registered type's JSON Schema (draft 2020-12,
  what skilj registers), as skilj checks every payload it writes."
  (:require [clojure.string :as str]
            [skilj.json :as json])
  (:import (com.networknt.schema AbsoluteIri InputFormat JsonSchema JsonSchemaFactory
                                 JsonSchemaFactory$Builder SchemaLocation
                                 SpecVersion$VersionFlag ValidationMessage)
           (com.networknt.schema.resource ClasspathSchemaLoader SchemaLoader
                                          SchemaLoaders$Builder)
           (java.util ArrayDeque)
           (java.util.concurrent ConcurrentHashMap)
           (java.util.concurrent.atomic AtomicBoolean)
           (java.util.function Consumer)))

(defn- consumer ^Consumer [f]
  (reify Consumer
    (accept [_ x] (f x))))

(defn- schema-loader ^SchemaLoader [f]
  (reify SchemaLoader
    (getSchema [_ iri] (f iri))))

(defn- external-schema-blocked [^AbsoluteIri iri]
  (ex-info (str "External schema loading is blocked: " iri)
           {:skilj/error :external-schema-blocked
            :iri (str iri)}))

(def ^:private blocked-loader
  (schema-loader (fn [^AbsoluteIri iri] (throw (external-schema-blocked iri)))))

(def ^:private ^JsonSchemaFactory factory
  (JsonSchemaFactory/getInstance
   SpecVersion$VersionFlag/V202012
   (consumer (fn [^JsonSchemaFactory$Builder b]
               (.enableSchemaCache b false)
               (.schemaLoaders b (consumer (fn [^SchemaLoaders$Builder sl]
                                             (.add sl blocked-loader))))))))

(def ^:private max-compiled-schemas 256)
(def ^:private ^ConcurrentHashMap compiled (ConcurrentHashMap.))
(def ^:private ^ArrayDeque compiled-order (ArrayDeque. max-compiled-schemas))

(defn schema-text
  "A schema given as a map or as JSON text, as the text stored with the type.
  Text is kept verbatim; a map is written as compact, sorted JSON."
  ^String [schema]
  (if (string? schema) schema (json/write-str schema)))

(defn- compile-schema ^JsonSchema [^String text]
  (if-let [entry (.get compiled text)]
    (let [^AtomicBoolean used (:used entry)]
      (when-not (.get used)
        (.set used true))
      (:schema entry))
    (let [s (.getSchema factory text)]
      (locking compiled-order
        (if-let [entry (.get compiled text)]
          (let [^AtomicBoolean used (:used entry)]
            (when-not (.get used)
              (.set used true))
            (:schema entry))
          (do
            (loop []
              (when (>= (.size compiled) max-compiled-schemas)
                (when-let [candidate (.pollFirst compiled-order)]
                  (when-let [entry (.get compiled candidate)]
                    (let [^AtomicBoolean used (:used entry)]
                      (if (.getAndSet used false)
                        (.addLast compiled-order candidate)
                        (.remove compiled candidate))))
                  (recur))))
            (.put compiled text {:schema s :used (AtomicBoolean. true)})
            (.addLast compiled-order text)
            s))))))

(defn errors
  "Why `payload-json` doesn't match `schema-text`, empty when it does.
  Blocked external schema references are returned as a single error message."
  [^String schema-text ^String payload-json]
  (try
    (mapv #(.getMessage ^ValidationMessage %)
          (.validate (compile-schema schema-text) payload-json InputFormat/JSON))
    (catch clojure.lang.ExceptionInfo e
      (if (= :external-schema-blocked (:skilj/error (ex-data e)))
        [(.getMessage e)]
        (throw e)))))

(def ^:private allowed-meta-uris
  "Classpath URIs requested by networknt 1.5.6 when loading the five supported
  draft meta-schemas. Re-verify this allowlist if json-schema-validator is
  upgraded."
  #{"classpath:draft/2020-12/schema"
    "classpath:draft/2020-12/meta/validation"
    "classpath:draft/2020-12/meta/core"
    "classpath:draft/2020-12/meta/applicator"
    "classpath:draft/2020-12/meta/unevaluated"
    "classpath:draft/2020-12/meta/meta-data"
    "classpath:draft/2020-12/meta/format-annotation"
    "classpath:draft/2020-12/meta/content"
    "classpath:draft/2019-09/schema"
    "classpath:draft/2019-09/meta/validation"
    "classpath:draft/2019-09/meta/core"
    "classpath:draft/2019-09/meta/applicator"
    "classpath:draft/2019-09/meta/meta-data"
    "classpath:draft/2019-09/meta/format"
    "classpath:draft/2019-09/meta/content"
    "classpath:draft-07/schema"
    "classpath:draft-06/schema"
    "classpath:draft-04/schema"})

(def ^:private meta-schema-loader
  (let [classpath-loader (ClasspathSchemaLoader.)]
    (schema-loader
     (fn [^AbsoluteIri iri]
       (if (contains? allowed-meta-uris (str iri))
         (or (.getSchema classpath-loader iri)
             (throw (external-schema-blocked iri)))
         (throw (external-schema-blocked iri)))))))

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
      (let [meta-factory (JsonSchemaFactory/getInstance
                          flag
                          (consumer (fn [^JsonSchemaFactory$Builder b]
                                      (.schemaLoaders b (consumer (fn [^SchemaLoaders$Builder sl]
                                                                    (.add sl meta-schema-loader)))))))
            v (.getSchema meta-factory (SchemaLocation/of uri))]
        (swap! meta-validators assoc uri v)
        v)))

(def ^:private ref-keywords #{"$ref" "$dynamicRef" "$recursiveRef"})
(def ^:private named-schemas #{"properties" "patternProperties" "dependentSchemas"
                               "definitions" "$defs" "dependencies"})
(def ^:private data-keywords #{"enum" "const" "default" "examples" "required"
                               "dependentRequired"})

(defn- local-refs-only?
  "True when every `$ref`, `$dynamicRef`, and `$recursiveRef` keyword value
  is a string starting with `#`, skipping keys of named schema maps and literal
  data keywords."
  [x]
  (cond
    (map? x)
    (every? (fn [[k v]]
              (cond
                (ref-keywords k) (and (string? v) (str/starts-with? v "#"))
                (data-keywords k) true
                (and (named-schemas k) (map? v)) (every? local-refs-only? (vals v))
                :else (local-refs-only? v)))
            x)
    (sequential? x) (every? local-refs-only? x)
    :else true))

(defn valid-schema?
  "skilj's `valid_schema`: JSON that `jsonschema::validator_for` accepts -
  an object or boolean valid against the meta-schema of the draft its
  `$schema` names (2020-12 when it names none), with only local `#`
  references. Does not insert into the compiled payload-validator cache."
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
                    (local-refs-only? parsed)
                    (empty? (.validate (meta-validator meta) text InputFormat/JSON))
                    (try (.getSchema factory text) true (catch Exception _ false))))))))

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
