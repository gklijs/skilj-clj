(ns skilj.errors
  "skilj's error messages, hints and guides, by code: the message template
  skilj-core's error types render (`resources/skilj/error_messages.tsv`) and
  the guidance docs/architecture.md §258 attaches to a code
  (`resources/skilj/error_guidance.tsv`)."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [skilj.json :as json]))

(defn- tsv-resource [name]
  (->> (slurp (io/resource name) :encoding "UTF-8")
       str/split-lines
       (remove #(or (str/blank? %) (str/starts-with? % "#")))
       (map #(str/split % #"\t" -1))))

(def ^:private messages
  "skilj's message template per error code."
  (delay (into {} (map (fn [[code msg]] [code msg])) (tsv-resource "skilj/error_messages.tsv"))))

(def guidance
  "skilj's hint and guide per error code (a delay)."
  (delay (into {} (map (fn [[code hint guide]] [code {:hint hint :guide guide}]))
               (tsv-resource "skilj/error_guidance.tsv"))))

(defn- debug-str
  "A string as Rust's `{:?}` shows it."
  [s]
  (json/write-ordered (str s)))

(defn message-for
  "skilj's message for `code`, its placeholders filled from `args`."
  [code args]
  (when-let [template (@messages code)]
    (str/replace template #"\{([A-Za-z0-9_]*)(:\?)?\}"
                 (fn [[_ k debug?]]
                   (let [v (get args k (get args (keyword k)))]
                     (cond (nil? v) (str "{" k "}")
                           debug? (debug-str v)
                           :else (str v)))))))

(defn message
  "skilj's message for `code` (a string, or a keyword as skilj-clj spells
  codes), with the constants skilj's templates name filled in."
  ([code] (message code {}))
  ([code args]
   (message-for (if (keyword? code) (str/replace (name code) "-" "_") code)
                (merge {"SUBJECT_KEY" "secret" "CORRELATION_ID_MAX_LEN" 200} args))))

(defn code-keyword
  "skilj's code as skilj-clj's `:skilj/error` keyword: `invalid_schema` ->
  `:invalid-schema`."
  [code]
  (keyword (str/replace code "_" "-")))

(defn code-string
  "skilj-clj's `:skilj/error` keyword as skilj's code."
  [k]
  (str/replace (name k) "-" "_"))
