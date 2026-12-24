(ns skilj.graphql.federation
  "`/graphql` as an Apollo Federation v2 subgraph, as skilj serves it
  (docs/architecture.md §194, the spec's `FederatedSubgraph`): the names a
  prefix gives skilj's types and root fields, and the published description
  a router composes.

  Turned on with `start!`'s `:graphql-federation {:prefix \"ledger\"
  :publish [\"banking\"]}`. Every schema `/graphql` serves then has its types
  and root fields under the prefix (`LedgerRole`, `ledgerQueryEvents`), and
  each projection's type is an entity keyed by `projectionKey`, which
  `_entities` looks up as `projection` does for the same caller. The
  description (`_service`, `skilj.core/federation-sdl`) names the published
  bounded contexts, except one made from a template, and marks what a read
  or write grant doesn't face `@inaccessible`: still callable directly,
  absent from the supergraph. It is the text skilj (Rust) publishes, byte
  for byte."
  (:require [clojure.string :as str])
  (:import (graphql.language AstTransformer Document EnumTypeDefinition EnumValueDefinition Field
                             FieldDefinition FragmentDefinition InputObjectTypeDefinition InputValueDefinition
                             ListType NodeVisitorStub NonNullType ObjectTypeDefinition OperationDefinition
                             OperationDefinition$Operation TypeDefinition TypeName UnionTypeDefinition)
           (graphql.schema.idl TypeDefinitionRegistry)
           (graphql.util TraverserContext TreeTransformerUtil)
           (java.util.function Consumer)))

;; --- names -------------------------------------------------------------------------

(def ^:private root-types #{"Query" "Mutation" "Subscription"})
(def ^:private system-scalars #{"Int" "Float" "String" "Boolean" "ID"})

(def projection-key-field
  "The field a projection entity is keyed by. Reserved at the top level of
  every projection type, federated or not, as in skilj."
  "projectionKey")

(defn- with-first [f s]
  (if (str/blank? s) s (str (f (subs s 0 1)) (subs s 1))))

(defn type-name
  "The name of skilj's type `n` under `prefix` (skilj's `Naming::ty`)."
  [prefix n]
  (if (empty? prefix) n (str (with-first str/upper-case prefix) n)))

(defn root-name
  "The name of skilj's root field `n` under `prefix` (`Naming::root`)."
  [prefix n]
  (if (empty? prefix) n (str (with-first str/lower-case prefix) (with-first str/upper-case n))))

(defn options
  "`start!`'s `:graphql-federation` checked: `{:prefix :published}`, nil when
  it isn't given. Refuses a prefix that isn't ASCII letters and digits
  starting with a letter, as skilj's `build()` does."
  [{:keys [prefix publish] :as given}]
  (when given
    (let [prefix (or prefix "")]
      (when-not (and (string? prefix) (re-matches #"(?:[A-Za-z][A-Za-z0-9]*)?" prefix))
        (throw (ex-info (str "GraphQL name prefix " (pr-str prefix) " must be ASCII letters and digits, starting with "
                             "a letter")
                        {:skilj/error :invalid-federation-options})))
      {:prefix prefix :published (set publish)})))

(defn prefix-of
  "The prefix of `engine`'s names; empty without federation."
  [engine]
  (get-in engine [:graphql-federation :prefix] ""))

(defn- consumer ^Consumer [f] (reify Consumer (accept [_ b] (f b))))

(defn prefixed
  "`document`, skilj's schema, with its own types and root fields named under
  `prefix`."
  ^Document [prefix ^Document document]
  (if (empty? prefix)
    document
    (let [ty (fn [n] (if (or (root-types n) (system-scalars n)) n (type-name prefix n)))
          change (fn [^TraverserContext ctx node] (TreeTransformerUtil/changeNode ctx node))]
      (.transform
       (AstTransformer.) document
       (proxy [NodeVisitorStub] []
         (visitTypeName [^TypeName n ctx]
           (change ctx (.transform n (consumer #(.name ^graphql.language.TypeName$Builder % (ty (.getName n)))))))
         (visitObjectTypeDefinition [^ObjectTypeDefinition n ctx]
           (change ctx (.transform n (consumer #(.name ^graphql.language.ObjectTypeDefinition$Builder % (ty (.getName n)))))))
         (visitInputObjectTypeDefinition [^InputObjectTypeDefinition n ctx]
           (change ctx (.transform n (consumer #(.name ^graphql.language.InputObjectTypeDefinition$Builder % (ty (.getName n)))))))
         (visitEnumTypeDefinition [^EnumTypeDefinition n ctx]
           (change ctx (.transform n (consumer #(.name ^graphql.language.EnumTypeDefinition$Builder % (ty (.getName n)))))))
         (visitUnionTypeDefinition [^UnionTypeDefinition n ctx]
           (change ctx (.transform n (consumer #(.name ^graphql.language.UnionTypeDefinition$Builder % (ty (.getName n)))))))
         (visitFieldDefinition [^FieldDefinition n ^TraverserContext ctx]
           (let [parent (.getParentNode ctx)]
             (if (and (instance? ObjectTypeDefinition parent) (root-types (.getName ^ObjectTypeDefinition parent)))
               (change ctx (.transform n (consumer #(.name ^graphql.language.FieldDefinition$Builder %
                                                           (root-name prefix (.getName n))))))
               graphql.util.TraversalControl/CONTINUE))))))))

;; --- what types reach -----------------------------------------------------------------

(defn base-type
  "The name of the type `t` wraps."
  [t]
  (cond (instance? NonNullType t) (recur (.getType ^NonNullType t))
        (instance? ListType t) (recur (.getType ^ListType t))
        :else (.getName ^TypeName t)))

(defn- field-refs [^FieldDefinition f]
  (cons (base-type (.getType f))
        (map #(base-type (.getType ^InputValueDefinition %)) (.getInputValueDefinitions f))))

(defn- refs [d]
  (condp instance? d
    ObjectTypeDefinition (mapcat field-refs (.getFieldDefinitions ^ObjectTypeDefinition d))
    InputObjectTypeDefinition (map #(base-type (.getType ^InputValueDefinition %))
                                   (.getInputValueDefinitions ^InputObjectTypeDefinition d))
    UnionTypeDefinition (map base-type (.getMemberTypes ^UnionTypeDefinition d))
    []))

(defn reachable
  "The types of `registry` reached from its root fields `admitted?` accepts,
  by name, the root types included."
  [^TypeDefinitionRegistry registry admitted?]
  (let [defs (into {} (.types registry))]
    (loop [todo (vec (for [root root-types
                           :let [d (defs root)] :when d
                           ^FieldDefinition f (.getFieldDefinitions ^ObjectTypeDefinition d)
                           :when (admitted? (.getName f))
                           r (field-refs f)]
                       r))
           seen root-types]
      (if-let [n (peek todo)]
        (if (or (seen n) (not (defs n)))
          (recur (pop todo) seen)
          (recur (into (pop todo) (refs (defs n))) (conj seen n)))
        seen))))

;; --- the description ------------------------------------------------------------------

(defn- type-str [t]
  (cond (instance? NonNullType t) (str (type-str (.getType ^NonNullType t)) "!")
        (instance? ListType t) (str "[" (type-str (.getType ^ListType t)) "]")
        :else (.getName ^TypeName t)))

(defn- input-str [^InputValueDefinition i] (str (.getName i) ": " (type-str (.getType i))))

(defn- field-str [^FieldDefinition f]
  (str "\t" (.getName f)
       (when-let [args (seq (.getInputValueDefinitions f))] (str "(" (str/join ", " (map input-str args)) ")"))
       ": " (type-str (.getType f))))

(defn- block [header lines] (str header " {\n" (str/join (map #(str % "\n") lines)) "}\n"))

(def ^:private tail
  "The directives and the federation link async-graphql ends the text with."
  (str "\"\"\"\nDirects the executor to include this field or fragment only when the `if` argument is true.\n\"\"\"\n"
       "directive @include(if: Boolean!) on FIELD | FRAGMENT_SPREAD | INLINE_FRAGMENT\n"
       "\"\"\"\nDirects the executor to skip this field or fragment when the `if` argument is true.\n\"\"\"\n"
       "directive @skip(if: Boolean!) on FIELD | FRAGMENT_SPREAD | INLINE_FRAGMENT\n"
       "extend schema @link(\n"
       "\turl: \"https://specs.apollo.dev/federation/v2.5\",\n"
       "\timport: [\"@key\", \"@tag\", \"@shareable\", \"@inaccessible\", \"@override\", \"@external\", \"@provides\", "
       "\"@requires\", \"@composeDirective\", \"@interfaceObject\", \"@requiresScopes\"]\n)\n\n"))

(defn sdl
  "`registry`'s federation SDL as async-graphql writes it. `entities` are the
  projection types, `published?` says whether a root field is published, and
  `hidden` the types no published one reaches. `:subscription?` adds the
  `Subscription` type at the end, as skilj does in the description it
  publishes (async-graphql leaves it out)."
  [^TypeDefinitionRegistry registry {:keys [entities published? hidden subscription?]}]
  (let [types (into (sorted-map) (.types registry))
        mark #(when % " @inaccessible")
        root-lines (fn [^ObjectTypeDefinition d]
                     (for [^FieldDefinition f (.getFieldDefinitions d)
                           :when (not (str/starts-with? (.getName f) "_"))]
                       (str (field-str f) (mark (not (published? (.getName f)))))))]
    (str
     (str/join
      (for [[n ^TypeDefinition d] types
            :when (not (or (#{"_Entity" "_Service"} n) (= "Subscription" n)))
            :let [hidden? (contains? hidden n)]]
        (str
         (condp instance? d
           ObjectTypeDefinition
           (block (str "type " n (when (contains? entities n) (str " @key(fields: \"" projection-key-field "\")")) (mark hidden?))
                  (if (root-types n) (root-lines d) (map field-str (.getFieldDefinitions ^ObjectTypeDefinition d))))
           InputObjectTypeDefinition
           (block (str "input " n (mark hidden?))
                  (map #(str "\t" (input-str %) (mark hidden?)) (.getInputValueDefinitions ^InputObjectTypeDefinition d)))
           EnumTypeDefinition
           (block (str "enum " n (mark hidden?))
                  (map #(str "\t" (.getName ^EnumValueDefinition %)) (.getEnumValueDefinitions ^EnumTypeDefinition d)))
           UnionTypeDefinition
           (str "union " n (mark hidden?) " = "
                (str/join " | " (map type-str (.getMemberTypes ^UnionTypeDefinition d))) "\n"))
         "\n")))
     tail
     (when-let [d (and subscription? (get types "Subscription"))]
       (str "\n" (block "type Subscription" (map field-str (.getFieldDefinitions ^ObjectTypeDefinition d))))))))

;; --- _service -------------------------------------------------------------------------

(defn service-request?
  "Whether the request asks for nothing but `_service` (and `__typename`):
  what a router or `rover subgraph introspect` sends for the description,
  answered with the published one whoever asks (skilj's
  `is_service_request`)."
  [^String query operation-name]
  (boolean
   (when (and query (str/includes? query "_service"))
     (when-let [^Document document (try (.parseDocument (graphql.parser.Parser.) query) (catch Exception _ nil))]
       (let [ops (.getDefinitionsOfType document OperationDefinition)
             ^OperationDefinition op (or (when operation-name
                                           (some #(when (= operation-name (.getName ^OperationDefinition %)) %) ops))
                                         (when (= 1 (count ops)) (first ops)))]
         (when (and op (empty? (.getDefinitionsOfType document FragmentDefinition))
                    (= OperationDefinition$Operation/QUERY (.getOperation op)))
           (let [selections (.getSelections (.getSelectionSet op))
                 names (map #(when (instance? Field %) (.getName ^Field %)) selections)]
             (and (some #{"_service"} names) (every? #{"_service" "__typename"} names)))))))))

(def service-limits
  "The bounds on a `_service` request: anyone may send one, and each `sdl`
  it selects is a copy of the whole description."
  {:max-depth 3 :max-complexity 4 :max-expensive-fields 0})
