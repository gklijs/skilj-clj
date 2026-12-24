(ns skilj.agent-tools
  "Commands as AI-agent tools (skilj's `agent_tools`, docs/architecture.md
  §263): the tool definition - `{\"name\" \"description\" \"inputSchema\"}`, what
  MCP's `tools/list` answers and function-calling APIs accept - of each
  command type marked `:agent-callable`. Nothing here touches the database;
  `skilj.agent` serves the tools.

  A command type takes, all code only and never stored:

    :agent-callable   true offers it as a tool (default: not)
    :description      what the tool says it does; without one the payload
                      schema's own description, then a generic sentence
    :rejection-kinds  the kinds decide may reject with, for the agent to
                      recover from; documentation, not checked"
  (:require [clojure.string :as str]
            [skilj.json :as json]
            [skilj.schema :as schema]))

(def ^:private idempotency-key-description
  (str "Optional. A key of your choosing that makes retrying this call safe: reuse the same key when you retry the same"
       " command, and a new one for a new command. Only an accepted command is remembered under its key, for a limited"
       " time; a rejected one is decided again on retry."))

(defn tool-name [context command] (str context "-" command))

(defn split-tool-name
  "The bounded context and command a tool name is made of, split at its
  first `-`, which no bounded context name contains; nil for any other name."
  [tool]
  (let [i (str/index-of tool "-")]
    (when (and i (pos? i) (< (inc i) (count tool)))
      [(subs tool 0 i) (subs tool (inc i))])))

(defn valid-tool-name?
  "What MCP clients and function-calling APIs accept as a name."
  [tool]
  (boolean (re-matches #"[a-zA-Z0-9_-]{1,64}" tool)))

;; --- self-contained schemas ----------------------------------------------------------

(def ^:private named-schemas
  "Keywords whose value maps names to schemas: the names are the payload's
  fields, never keywords, so a field called `$ref` is a field."
  #{"properties" "patternProperties" "dependentSchemas"})

(def ^:private data-keywords
  "Keywords whose value is data, not a schema."
  #{"enum" "const" "default" "examples" "required"})

(defn- refuse-schema [reason] (throw (ex-info reason {::schema-problem reason})))

(declare inline)

(defn- inline-keyword [tables stack k v]
  (cond
    (data-keywords k) v
    (and (named-schemas k) (map? v)) (update-vals v #(inline tables stack false %))
    :else (inline tables stack false v)))

(defn- inline
  "`x` with every local `$ref` replaced by the definition it names. `stack`
  holds the definitions being inlined, to find one that reaches itself."
  [tables stack root? x]
  (cond
    (and (map? x) (contains? x "$ref"))
    (let [ref (get x "$ref")
          quoted (json/write-str ref)
          _ (when-not (string? ref) (refuse-schema "a $ref that isn't a string"))
          _ (when (= "#" ref) (refuse-schema "the payload type refers to itself"))
          [_ table escaped] (or (re-matches #"(?s)#/(\$defs|definitions)/(.*)" ref)
                                (refuse-schema (str "the $ref " quoted " can't be resolved")))
          definition-name (-> escaped (str/replace "~1" "/") (str/replace "~0" "~"))
          _ (when (some #{definition-name} stack)
              (refuse-schema (str "the definition " (json/write-str definition-name) " refers to itself")))
          definition (get-in tables [table definition-name] ::none)
          _ (when (= ::none definition) (refuse-schema (str "the $ref " quoted " can't be resolved")))
          inlined (inline tables (conj stack definition-name) false definition)]
      ;; A `$ref`'s siblings (a description, a default) win over the
      ;; definition's own.
      (if (map? inlined)
        (into inlined (map (fn [[k v]] [k (inline-keyword tables stack k v)])) (dissoc x "$ref"))
        inlined))

    (map? x)
    (into {} (map (fn [[k v]] [k (inline-keyword tables stack k v)]))
          (if root? (dissoc x "$defs" "definitions" "$schema") x))

    (sequential? x) (mapv #(inline tables stack false %) x)
    :else x))

(defn portable-schema
  "A self-contained copy of a parsed JSON Schema: every local `$ref` inlined,
  without `$defs`, `definitions` and `$schema`, as strict function-calling
  APIs want it. Throws ex-info with `::schema-problem` for a recursive
  schema, or a `$ref` that doesn't resolve."
  [parsed]
  (inline (when (map? parsed) (select-keys parsed ["$defs" "definitions"])) [] true parsed))

;; --- definitions ---------------------------------------------------------------------

(defn- tool-definition [context {:keys [name description rejection-kinds] :as command-type}]
  (let [tool (tool-name context name)
        refuse (fn [reason]
                 (throw (ex-info (str "command type " (json/write-str name) " in bounded context " (json/write-str context)
                                      " is marked :agent-callable but can't be an agent tool (tool name "
                                      (json/write-str tool) "): " reason)
                                 {:skilj/error :agent-tool-refused :bounded-context context :command-type name
                                  :tool tool})))
        _ (when-not (valid-tool-name? tool)
            (refuse (str "the tool name " (json/write-str tool) " must match ^[a-zA-Z0-9_-]{1,64}$: shorten the bounded"
                         " context or command name, or remove :agent-callable")))
        parsed (json/read-str (schema/schema-text (:schema command-type)))
        payload (try (portable-schema parsed)
                     (catch clojure.lang.ExceptionInfo e
                       (if-let [reason (::schema-problem (ex-data e))]
                         (refuse (str "its payload schema can't be made self-contained (" reason "): remove the recursion"
                                      " from the payload, or remove :agent-callable"))
                         (throw e))))
        schema-description (when (map? parsed) (get parsed "description"))
        text (or description
                 (when (and (string? schema-description) (not (str/blank? schema-description))) schema-description)
                 (str "Submits the " name " command of " context "."))]
    (json/canonical
     {"name" tool
      "description" (cond-> text
                      (seq rejection-kinds)
                      (str "\n\nRejection kinds: " (str/join ", " (map clojure.core/name rejection-kinds)) "."))
      "inputSchema" {"type" "object"
                     "properties" {"payload" payload
                                   "idempotency_key" {"type" "string" "description" idempotency-key-description}}
                     "required" ["payload"]
                     "additionalProperties" false}})))

(defn marked-commands
  "The command types of the declared `contexts` marked `:agent-callable`, as
  `{:bounded-context :name :definition}` sorted by tool name. Throws
  `:agent-tool-refused` for one that can't be a tool: marking it asked for
  the tool, so leaving it out silently would contradict the mark."
  [contexts]
  (->> (for [[context {:keys [command-types]}] (sort-by key contexts)
             command-type (sort-by :name command-types)
             :when (:agent-callable command-type)]
         {:bounded-context context :name (:name command-type) :definition (tool-definition context command-type)})
       (sort-by #(get-in % [:definition "name"]))
       vec))

(defn definitions
  "The tool definitions of the declared `contexts`, sorted by name: the
  `tools` array the endpoint's `tools/list` answers a caller who may submit
  them all."
  [contexts]
  (mapv :definition (marked-commands contexts)))
