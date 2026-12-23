(ns skilj.graphql
  "skilj's GraphQL surface (skilj-graphql), served by skilj-clj on
  graphql-java: the same schema, field by field, built per caller as skilj
  builds it, and the same answers and error codes.

  The schema is skilj's catalogue (`resources/skilj/graphql_schema.graphqls`,
  captured from skilj), narrowed to what the caller may reach - its root
  fields by tier (superadmin, admin, read), and the projection types of the
  bounded contexts it holds grants in - plus a type per projection
  (`<context>_<Projection>`), generated from the projection's state schema.
  A caller without a credential sees every root field but no projection,
  and can't introspect.

  Callers authenticate with a bearer JWT their identity provider signed;
  the Role whose external subject it names is the caller. Resolvers are in
  `skilj.graphql.resolvers`."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.tools.logging :as log]
            [skilj.access :as access]
            [skilj.db :as db]
            [skilj.graphql.limits :as limits]
            [skilj.json :as json]
            [skilj.rest :as rest])
  (:import (graphql ExecutionInput GraphQL GraphQLError GraphqlErrorBuilder)
           (graphql.execution DataFetcherExceptionHandler DataFetcherExceptionHandlerResult ResultPath)
           (graphql.language Definition Document FieldDefinition ListType NonNullType ObjectTypeDefinition
                             InputObjectTypeDefinition InputValueDefinition TypeName UnionTypeDefinition
                             EnumTypeDefinition ScalarTypeDefinition)
           (graphql.schema DataFetcher DataFetchingEnvironment GraphQLSchema TypeResolver)
           (graphql.schema.idl RuntimeWiring SchemaGenerator SchemaParser TypeDefinitionRegistry
                               TypeRuntimeWiring)
           (graphql.schema.idl TypeRuntimeWiring$Builder)
           (java.util.concurrent CompletableFuture)
           (org.reactivestreams Publisher Subscriber Subscription)))

;; --- tiers -----------------------------------------------------------------------

(def ^:private tiers
  "skilj-graphql's `ROOT_FIELD_TIERS`."
  (into {}
        (map (fn [[f t]] [f t]))
        [["boundedContexts" :superadmin] ["capabilityOverview" :superadmin] ["capabilityHistory" :superadmin]
         ["masterKeys" :superadmin] ["capabilityDelegation" :admin] ["projections" :admin]
         ["scheduledEventTypes" :admin] ["eventTypes" :admin] ["commandTypes" :admin] ["queryEvents" :admin]
         ["searchUsedTags" :admin] ["countEvents" :admin] ["inspectEvent" :admin] ["epoch" :read]
         ["inspectSnapshot" :admin] ["fetchCommands" :admin] ["commandProposals" :admin] ["dryRunCommand" :admin]
         ["listPrivateFieldGrants" :read] ["parkedDeliveries" :admin] ["projectionSchema" :read] ["projection" :read]
         ["createSuperadmin" :bootstrap] ["rotateMasterKey" :superadmin] ["assignMasterKey" :superadmin]
         ["createRole" :superadmin] ["setRoleIdentitySubjectKey" :superadmin] ["revokeRole" :superadmin]
         ["grantRoleAccessMapping" :superadmin] ["revokeRoleAccessMapping" :superadmin] ["grantCapability" :admin]
         ["revokeCapability" :admin] ["setDelegableCapabilities" :superadmin] ["addBoundedContext" :superadmin]
         ["createBoundedContextFromTemplate" :superadmin] ["resyncBoundedContextFromTemplate" :superadmin]
         ["archiveBoundedContext" :admin] ["deleteBoundedContext" :superadmin] ["setPayloadLimits" :superadmin]
         ["registerEventType" :admin] ["registerCommandType" :admin] ["registerProjection" :admin]
         ["rebuildProjection" :admin] ["discardProjectionRebuild" :admin] ["retryParkedDelivery" :admin]
         ["discardParkedDelivery" :admin] ["createExternalEventToken" :admin] ["createDirectCreationToken" :admin]
         ["createEventReadToken" :admin] ["createCommandToken" :admin] ["revokeToken" :admin] ["submitCommand" :read]
         ["submitCommands" :read] ["approveCommand" :admin] ["rejectCommand" :admin] ["forgetSubject" :admin]
         ["grantPrivateFieldAccessForEvent" :read] ["grantPrivateFieldAccessForCommand" :read]
         ["revokePrivateFieldAccess" :read] ["allEvents" :read] ["eventsByType" :read] ["projectionUpdates" :read]]))

(defn- admits? [reach tier]
  (case reach
    :all true
    :admin (contains? #{:admin :read} tier)
    :read (= :read tier)))

;; --- visibility ------------------------------------------------------------------

(defn visibility
  "What the caller's schema shows - skilj's `Visibility`: `:reach` (`:all`
  for a superadmin and an anonymous caller, else `:admin` when any grant is
  admin, else `:read`), the bounded contexts it holds grants in (all for a
  superadmin, none for an anonymous caller) and its capabilities there."
  [ds caller]
  (cond
    (nil? caller) {:reach :all :contexts #{} :capabilities #{} :all-contexts false}
    (:superadmin caller) {:reach :all :all-contexts true}
    :else (let [grants (access/grants-of-role ds (:id caller))]
            {:reach (if (some #(= :admin (:level %)) grants) :admin :read)
             :contexts (set (map :bounded-context grants))
             :capabilities (set (for [g grants c (:capabilities g)] [(:bounded-context g) c]))
             :all-contexts false})))

(defn- admits-projection? [{:keys [all-contexts contexts capabilities]} context requires-capability]
  (or all-contexts
      (and (contains? contexts context)
           (or (nil? requires-capability) (contains? capabilities [context requires-capability])))))

;; --- projection types --------------------------------------------------------------

(defn- type-str [t]
  (cond (string? t) t (sequential? t) (first (remove #{"null"} (filter string? t)))))

(defn- snake->camel [s]
  (let [parts (str/split s #"_" -1)]
    (apply str (first parts) (map #(if (seq %) (str (str/upper-case (subs % 0 1)) (subs % 1)) %) (rest parts)))))

(defn- valid-name? [n]
  (and (re-matches #"[_A-Za-z][_0-9A-Za-z]*" n) (not (str/starts-with? n "__"))))

(def ^:private scalar-names {"string" "String" "integer" "Int" "number" "Float" "boolean" "Boolean"})

(defn- wrap-type [nullable name list?]
  (cond (and nullable (not list?)) name
        (not list?) (str name "!")
        nullable (str "[" name "!]")
        :else (str "[" name "!]!")))

(defn- object-from-schema
  "skilj-graphql's `object_from_schema_value`: `{:sdl [type definitions]
  :fields {graphql-name {:key json-key :kind ..}} :nested {type-name ..}}`,
  or nil when the schema has no properties."
  [type-name schema root depth]
  (let [properties (get schema "properties")]
    (when (and (map? properties) (seq properties))
      (let [required (set (get schema "required"))
            definitions (or (get root "$defs") (get root "definitions"))
            taken (atom (if (zero? depth) #{"_key"} #{}))
            extra (atom [])
            fields (atom [])]
        (doseq [[field-name field-schema] (sort-by key properties)
                :let [gql (snake->camel field-name)]
                :when (and (valid-name? gql) (not (@taken gql)))]
          (swap! taken conj gql)
          (let [nullable (not (contains? required field-name))
                fs (or (some (fn [v] (when (not= "null" (get v "type")) v)) (get field-schema "anyOf")) field-schema)
                ref-def (when (zero? depth)
                          (when-let [ref (get fs "$ref")]
                            (get definitions (last (str/split ref #"/")))))
                nested-name (str type-name "_" field-name)
                nested (when ref-def (object-from-schema nested-name ref-def root (inc depth)))
                enum-values (when (and ref-def (nil? nested) (= "string" (type-str (get ref-def "type"))))
                              ;; Only values that are GraphQL names, so none can
                              ;; write anything else into the SDL; with none, the
                              ;; field isn't an enum (skilj-graphql's build_field).
                              (let [vs (get ref-def "enum")]
                                (when (and (seq vs) (every? string? vs))
                                  (seq (filter valid-name? vs)))))
                t (type-str (get fs "type"))
                item-scalar (when (= "array" t) (scalar-names (type-str (get-in fs ["items" "type"]))))
                [ty kind] (cond
                            nested (do (swap! extra into (:sdl nested))
                                       [(wrap-type nullable nested-name false) {:kind :object :fields (:fields nested)}])
                            enum-values (do (swap! extra conj (str "enum " nested-name " {\n"
                                                                    (str/join "\n" (map #(str "  " %) enum-values)) "\n}"))
                                            [(wrap-type nullable nested-name false) {:kind :enum}])
                            item-scalar [(wrap-type nullable item-scalar true) {:kind :list :scalar item-scalar}]
                            (and (not= "array" t) (scalar-names t)) [(wrap-type nullable (scalar-names t) false)
                                                                     {:kind :scalar :scalar (scalar-names t)}]
                            :else [(wrap-type nullable "String" false) {:kind :json}])]
            (swap! fields conj [gql ty (assoc kind :key field-name)])))
        (let [fields (cond-> @fields
                       (and (zero? depth) (not (@taken "asOfSequence"))) (conj ["asOfSequence" "Int" {:kind :as-of}]))]
          {:sdl (into [(str "type " type-name " {\n" (str/join "\n" (map (fn [[n t]] (str "  " n ": " t)) fields)) "\n}")]
                      @extra)
           :fields (into {} (map (fn [[n _ k]] [n k])) fields)})))))

(defn- projection-types
  "The generated type of each projection the caller may see: `{:sdl [..]
  :types {type-name {:context :projection :fields ..}}}`."
  [ds vis]
  (let [contexts (map :name (db/query ds ["SELECT name FROM bounded_contexts ORDER BY name"]))
        taken (atom #{})]
    (reduce
     (fn [acc context]
       (if-not (or (:all-contexts vis) (contains? (:contexts vis) context))
         acc
         (reduce
          (fn [acc {:keys [name schema requires_capability]}]
            (let [type-name (str context "_" name)
                  root (try (json/read-str schema) (catch Exception _ nil))
                  obj (when (and (admits-projection? vis context requires_capability) (map? root))
                        (object-from-schema type-name root root 0))
                  names (when obj (map #(second (re-find #"^(?:type|enum) (\S+)" %)) (:sdl obj)))]
              (if (and obj (every? valid-name? names) (not-any? @taken names) (apply distinct? names))
                (do (swap! taken into names)
                    (-> acc
                        (update :sdl into (:sdl obj))
                        (assoc-in [:types type-name] {:context context :projection name :fields (:fields obj)})))
                acc)))
          acc
          (try (db/query ds [(str "SELECT name, schema, requires_capability FROM " (db/schema-ident context)
                                  ".projections ORDER BY name")])
               (catch Exception _ [])))))
     {:sdl [] :types {}}
     contexts)))

;; --- the schema --------------------------------------------------------------------

(def ^:private catalogue
  (delay (->> (str/split-lines (slurp (io/resource "skilj/graphql_schema.graphqls") :encoding "UTF-8"))
              (remove #(str/starts-with? % "#"))
              (str/join "\n"))))

(defn- type-name-of [t]
  (cond (instance? NonNullType t) (type-name-of (.getType ^NonNullType t))
        (instance? ListType t) (type-name-of (.getType ^ListType t))
        :else (.getName ^TypeName t)))

(defn- prune
  "The registry with only the types reachable from the root types."
  [^TypeDefinitionRegistry registry]
  (let [defs (into {} (map (fn [[k v]] [k v])) (.types registry))
        refs (fn [d]
               (cond
                 (instance? ObjectTypeDefinition d)
                 (mapcat (fn [^FieldDefinition f]
                           (cons (type-name-of (.getType f))
                                 (map #(type-name-of (.getType ^InputValueDefinition %)) (.getInputValueDefinitions f))))
                         (.getFieldDefinitions ^ObjectTypeDefinition d))
                 (instance? InputObjectTypeDefinition d)
                 (map #(type-name-of (.getType ^InputValueDefinition %)) (.getInputValueDefinitions ^InputObjectTypeDefinition d))
                 (instance? UnionTypeDefinition d)
                 (map type-name-of (.getMemberTypes ^UnionTypeDefinition d))
                 :else []))
        reachable (loop [todo ["Query" "Mutation" "Subscription"] seen #{}]
                    (if-let [[n & more] (seq todo)]
                      (if (or (seen n) (not (defs n)))
                        (recur more seen)
                        (recur (concat more (refs (defs n))) (conj seen n)))
                      seen))]
    (doseq [[n d] defs :when (not (reachable n))]
      (.remove registry ^Definition d))
    registry))

(defn- root-with [^ObjectTypeDefinition d keep?]
  (.transform d (reify java.util.function.Consumer
                  (accept [_ b]
                    (.fieldDefinitions ^graphql.language.ObjectTypeDefinition$Builder b
                                       (vec (filter keep? (.getFieldDefinitions d))))))))

(defn- registry-for
  "The caller's type definitions: the catalogue's root fields it may reach,
  and its projection types."
  [vis {:keys [sdl types]}]
  (let [base (.parse (SchemaParser.) ^String @catalogue)
        registry (TypeDefinitionRegistry.)
        has-projections (seq types)]
    (doseq [[n d] (.types base)]
      (.add registry
            ^Definition (if (#{"Query" "Mutation" "Subscription"} n)
                          (root-with d (fn [^FieldDefinition f]
                                         (let [fname (.getName f)]
                                           (and (admits? (:reach vis) (tiers fname :read))
                                                (or has-projections (not (#{"projection" "projectionUpdates"} fname)))))))
                          d)))
    (when-let [schema-def (.orElse (.schemaDefinition base) nil)] (.add registry schema-def))
    (when has-projections
      (.merge registry (.parse (SchemaParser.) (str (str/join "\n\n" sdl) "\n\nunion ProjectionResult = "
                                                    (str/join " | " (sort (keys types)))))))
    (prune registry)))

;; --- resolvers and errors ------------------------------------------------------------

(defonce ^{:doc "Root field resolvers: field name -> (fn [ctx args env])."} resolvers (atom {}))

(defn- error-extensions [code]
  (let [{:keys [hint guide]} (@rest/guidance code)]
    (cond-> (array-map "code" code) hint (assoc "hint" hint) guide (assoc "guide" guide))))

(defn coded-error
  "A GraphQL error with skilj's code `code` (and its hint and guide)."
  [code message]
  (ex-info message {::code code ::message message}))

(defn uncoded-error
  "A GraphQL error without a code - async-graphql's bare `Error::new`."
  [message]
  (ex-info message {::message message ::uncoded true}))

(defn error-of [^Throwable t]
  (let [data (ex-data t)]
    (cond
      (::uncoded data) [nil (::message data)]
      (::code data) [(::code data) (::message data)]
      (:skilj/error data) (let [[_ code message] (rest/core-error t)] [code message])
      :else (do (log/error t "skilj: a GraphQL resolver failed")
                ["database_error" "an internal database error occurred"]))))

(def ^:private exception-handler
  (reify DataFetcherExceptionHandler
    (handleException [_ params]
      (let [t (let [e (.getException params)] (if (instance? java.util.concurrent.CompletionException e) (.getCause e) e))
            [code message] (error-of t)
            err (cond-> (-> (GraphqlErrorBuilder/newError)
                            (.message ^String message (object-array 0))
                            (.location (.getSourceLocation params))
                            (.path (.getPath params)))
                  code (.extensions (java.util.LinkedHashMap. ^java.util.Map (error-extensions code)))
                  true (.build))]
        (CompletableFuture/completedFuture
         (-> (DataFetcherExceptionHandlerResult/newResult) (.error ^GraphQLError err) (.build)))))))

(defn- root-fetcher [field]
  (reify DataFetcher
    (get [_ env]
      (let [ctx (.getRoot ^DataFetchingEnvironment env)
            f (or (get @resolvers field)
                  (fn [_ _ _] (throw (coded-error "unsupported" (str "skilj-clj doesn't serve " field " yet")))))]
        (f ctx (into {} (.getArguments env)) env)))))

(def ^:private typename-resolver
  (reify TypeResolver
    (getType [_ env]
      (let [obj (.getObject env)]
        (.getObjectType (.getSchema env) (str (get obj "__typename")))))))

(defn- projection-fetchers
  "Field fetchers of the generated projection types: `{type {field fetcher}}`."
  [types]
  (letfn [(render [kind v]
            (when (some? v)
              (case (:kind kind)
                :scalar (case (:scalar kind)
                          "String" (when (string? v) v)
                          "Int" (when (integer? v) v)
                          "Float" (when (number? v) (double v))
                          "Boolean" (when (boolean? v) v))
                :list (when (sequential? v) (mapv #(render {:kind :scalar :scalar (:scalar kind)} %) v))
                :object (when (map? v) {"__state" v})
                :enum (when (string? v) v)
                :json (json/write-str v))))
          (fetchers [fields]
            (into {} (map (fn [[gql kind]]
                            [gql (reify DataFetcher
                                   (get [_ env]
                                     (let [src (.getSource ^DataFetchingEnvironment env)]
                                       (if (= :as-of (:kind kind))
                                         (get src "__asOfSequence")
                                         (render kind (get (get src "__state") (:key kind)))))))]))
                  fields))
          (nested [type-name fields]
            (into {type-name (fetchers fields)}
                  (for [[_ kind] fields :when (= :object (:kind kind))
                        :let [n (str type-name "_" (:key kind))]
                        e (nested n (:fields kind))]
                    e)))]
    (into {} (mapcat (fn [[t {:keys [fields]}]] (nested t fields))) types)))

(defn- build-schema [vis projections]
  (let [registry (registry-for vis projections)
        types (.types registry)
        wiring (RuntimeWiring/newRuntimeWiring)]
    (doseq [root ["Query" "Mutation" "Subscription"]
            :let [d (get types root)] :when d]
      (.type wiring (reduce (fn [^TypeRuntimeWiring$Builder b ^FieldDefinition f]
                              (.dataFetcher b (.getName f) ^DataFetcher (root-fetcher (.getName f))))
                            (TypeRuntimeWiring/newTypeWiring root)
                            (.getFieldDefinitions ^ObjectTypeDefinition d))))
    (doseq [[t fs] (projection-fetchers (:types projections)) :when (get types t)]
      (.type wiring (reduce (fn [^TypeRuntimeWiring$Builder b [n f]] (.dataFetcher b n ^DataFetcher f))
                            (TypeRuntimeWiring/newTypeWiring t) fs)))
    (doseq [[n d] types :when (instance? UnionTypeDefinition d)]
      (.type wiring (.typeResolver (TypeRuntimeWiring/newTypeWiring n) ^TypeResolver typename-resolver)))
    (.makeExecutableSchema (SchemaGenerator.) registry (.build wiring))))

(defonce ^:private schemas (atom {}))

(defn schema-for
  "The caller's schema, cached by its visibility and the projections it
  shows. Also returns the projection types, for the projection resolvers."
  [ds vis]
  (let [projections (projection-types ds vis)
        k [vis (:sdl projections)]]
    (or (get @schemas k)
        (let [built {:schema (build-schema vis projections) :projections (:types projections)}]
          (swap! schemas (fn [m] (assoc (if (> (count m) 256) {} m) k built)))
          built))))

;; --- executing ---------------------------------------------------------------------

(defn- introspects? [^String query]
  (boolean (re-find #"__schema|__type\b" (or query ""))))

(defn- levenshtein
  "async-graphql's `levenshtein_distance`, over bytes."
  [^String s1 ^String s2]
  (let [a (.getBytes s1 "UTF-8") b (.getBytes s2 "UTF-8")
        column (long-array (range (inc (alength a))))]
    (doseq [x (range (alength b))]
      (let [rx (aget b x)]
        (aset column 0 (long (inc x)))
        (loop [y 0 lastdiag (long x)]
          (when (< y (alength a))
            (let [olddiag (aget column (inc y))
                  lastdiag (if (not= rx (aget a y)) (inc lastdiag) lastdiag)]
              (aset column (inc y) (long (min (inc (aget column (inc y))) (inc (aget column y)) lastdiag)))
              (recur (inc y) olddiag))))))
    (aget column (alength a))))

(defn- suggestion
  "async-graphql's `make_suggestion`: the options close to `input`, nearest
  first, or nil."
  [options ^String input]
  (let [scored (keep (fn [^String o]
                       (let [d (levenshtein input o)
                             threshold (max (quot (count (.getBytes input "UTF-8")) 2)
                                            (max (quot (count (.getBytes o "UTF-8")) 2) 1))]
                         (when (< d threshold) [o d])))
                     options)]
    (when (seq scored)
      (str " Did you mean " (str/join ", " (map #(str "\"" (first %) "\"") (sort-by second scored))) "?"))))

(defn- async-graphql-message
  "A graphql-java validation message in async-graphql's words, where they
  differ."
  [^GraphQLSchema schema ^String message]
  (if-let [[_ field type] (re-find #"^Validation error \(FieldUndefined@\[[^\]]*\]\) : Field '([^']*)' in type '([^']*)' is undefined" message)]
    (str "Unknown field \"" field "\" on type \"" type "\"."
         (let [t (some-> schema (.getType type))]
           (when (instance? graphql.schema.GraphQLFieldsContainer t)
             (suggestion (map #(.getName ^graphql.schema.GraphQLFieldDefinition %)
                              (.getFieldDefinitions ^graphql.schema.GraphQLFieldsContainer t))
                         field))))
    message))

(defn- plain-error
  "An error as async-graphql writes it: without graphql-java's
  `classification`, and a root field's without its path - except a
  subscription field's (`keep-root-path?`)."
  [schema e & [keep-root-path?]]
  (let [e (into {} e)
        ext (dissoc (into {} (get e "extensions")) "classification")
        path (get e "path")]
    (cond-> (array-map "message" (async-graphql-message schema (get e "message")))
      (get e "locations") (assoc "locations" (get e "locations"))
      (and path (or keep-root-path? (> (count path) 1))) (assoc "path" path)
      (seq ext) (assoc "extensions" (into (array-map) (sort-by #(.indexOf ["code" "hint" "guide"] (key %)) ext))))))

(defn- ordered
  "An ExecutionResult as async-graphql writes it: data, then errors. As in
  async-graphql, a root field's error leaves no data at all."
  [schema spec & [subscription?]]
  (let [spec (into {} spec)
        errors (get spec "errors")
        root-error? (some #(= 1 (count (get (into {} %) "path"))) errors)]
    (cond-> (array-map "data" (when-not root-error? (get spec "data")))
      (seq errors) (assoc "errors" (mapv #(plain-error schema % subscription?) errors)))))

(def ^:private load-resolvers (delay (require 'skilj.graphql.resolvers 'skilj.graphql.registration 'skilj.graphql.parked
                                              'skilj.graphql.approvals 'skilj.graphql.subscriptions
                                              'skilj.graphql.templates)))

(defn- subscription-operation?
  "Whether the request's operation is a subscription (false when the
  document doesn't parse; execution reports that)."
  [query operation-name]
  (try
    (let [ops (.getDefinitionsOfType ^graphql.language.Document (.parseDocument (graphql.parser.Parser.) (str query)) graphql.language.OperationDefinition)
          op (if operation-name
               (some #(when (= operation-name (.getName ^graphql.language.OperationDefinition %)) %) ops)
               (when (= 1 (count ops)) (first ops)))]
      (= graphql.language.OperationDefinition$Operation/SUBSCRIPTION
         (some-> ^graphql.language.OperationDefinition op .getOperation)))
    (catch Exception _ false)))

(defn- run
  "Executes the request for `caller` with `connection` (a WebSocket
  connection's state, or nil): `[schema ExecutionResult]`, or nil for an
  anonymous caller's introspection, which skilj answers with no data."
  [engine caller connection {:keys [query variables operation-name]}]
  @load-resolvers
  (let [ds (:ds engine)
        vis (visibility ds caller)]
    (when-not (and (nil? caller) (introspects? query))
      (let [{:keys [schema projections]} (schema-for ds vis)
            gql (-> (GraphQL/newGraphQL ^GraphQLSchema schema)
                    (.defaultDataFetcherExceptionHandler exception-handler)
                    (.build))
            input (-> (ExecutionInput/newExecutionInput)
                      (.query (or query ""))
                      (.operationName operation-name)
                      (.variables (or variables {}))
                      (.root {:engine engine :caller caller :projections projections :connection connection})
                      (.build))]
        [schema (.execute gql input)]))))

(defn- limit-refusal
  "The answer to a request breaking one of the engine's `GraphqlLimits`, or
  nil: no data, and the error without a location, as async-graphql answers
  a request refused before it is validated."
  [engine query]
  (when-let [[code message] (limits/violation (limits/of engine) query)]
    (array-map "data" nil
               "errors" [(cond-> (array-map "message" message)
                           code (assoc "extensions" (error-extensions code)))])))

(defn execute
  "Executes a GraphQL request `{:query :variables :operation-name}` for
  `caller` (a Role, or nil). Returns the response as a map, ready for JSON.
  A subscription needs a WebSocket, as in skilj."
  [engine caller {:keys [query operation-name] :as request}]
  (if-let [refusal (limit-refusal engine query)]
    refusal
  (if (subscription-operation? query operation-name)
    (array-map "data" nil "errors" [(array-map "message" "Subscriptions are not supported on this transport.")])
    (if-let [[schema result] (run engine caller nil request)]
      (ordered schema (.toSpecification ^graphql.ExecutionResult result))
      (array-map "data" nil)))))

(defn- stream-error
  "The response a subscription stream ends with when it fails: no data, and
  the error at the subscription field."
  [^Throwable t]
  (let [[code message] (error-of t)
        loc ^graphql.language.SourceLocation (::location (ex-data t))
        path (::path (ex-data t))]
    (array-map "data" nil
               "errors" [(cond-> (array-map "message" message)
                           loc (assoc "locations" [(array-map "line" (.getLine loc) "column" (.getColumn loc))])
                           (seq path) (assoc "path" path)
                           code (assoc "extensions" (error-extensions code)))])))

(defn execute-stream
  "Executes a request over a WebSocket: `on-next` gets each response (one
  for a query or mutation, one per item for a subscription), then `on-done`
  is called. Returns a function that cancels a running subscription."
  [engine caller connection request on-next on-done]
  (if-let [refusal (limit-refusal engine (:query request))]
    (do (on-next refusal) (on-done) (fn []))
  (let [[schema ^graphql.ExecutionResult result] (run engine caller connection request)
        data (when result (.getData result))
        subscription? (subscription-operation? (:query request) (:operation-name request))]
    (cond
      (nil? result) (do (on-next (array-map "data" nil)) (on-done) (fn []))
      (instance? Publisher data)
      (let [subscription (promise)]
        (.subscribe ^Publisher data
                    (reify Subscriber
                      (onSubscribe [_ s] (deliver subscription s) (.request ^Subscription s Long/MAX_VALUE))
                      (onNext [_ r] (on-next (ordered schema (.toSpecification ^graphql.ExecutionResult r) true)))
                      (onError [_ t] (on-next (stream-error t)) (on-done))
                      (onComplete [_] (on-done))))
        (fn [] (when (realized? subscription) (.cancel ^Subscription @subscription))))
      :else (do (on-next (ordered schema (.toSpecification result) subscription?)) (on-done) (fn []))))))

(defn- auth-error [code message]
  (array-map "data" nil
             "errors" [(array-map "message" message "locations" [(array-map "line" 0 "column" 0)]
                                  "extensions" (error-extensions code))]))

(defn caller-for
  "The Role a request's Authorization header names, nil without one; or
  `{:error ..}` for a credential that doesn't verify."
  [engine authorization]
  (cond
    (nil? authorization) nil
    (not (str/starts-with? authorization "Bearer "))
    {:error (auth-error "malformed_credential" "Authorization header is not a well-formed \"Bearer <jwt>\" credential")}
    (nil? (:identity-provider engine))
    {:error (auth-error "no_identity_provider_configured"
                        "this deployment has no identity_provider configured - no bearer JWT can ever verify")}
    :else (try (access/role-for-jwt (:ds engine) (:identity-provider engine) (subs authorization 7))
               (catch clojure.lang.ExceptionInfo e
                 (let [[_ code message] (rest/core-error e)]
                   {:error (auth-error code message)})))))

(defn handler
  "The `/graphql` endpoint for `engine`, as a function from a request map
  to a response map (see `skilj.rest/handler`)."
  [engine]
  (fn [{:keys [method headers body body-bytes]}]
    (let [header (some (fn [[k v]] (when (.equalsIgnoreCase "authorization" ^String k) v)) headers)
          max-body (:max-request-body-bytes (limits/of engine))]
      (cond
        (not= "POST" (str/upper-case (or method "")))
        {:status 405 :headers {"allow" "POST"} :body ""}
        ;; skilj-graphql's `limit_request_body`: before authentication or parsing.
        (> (long (or body-bytes (count (.getBytes (str body) "UTF-8")))) (long max-body))
        {:status 413 :headers {"content-type" "text/plain; charset=utf-8"}
         :body (str "request body exceeds " max-body " bytes")}
        :else
        (let [caller (caller-for engine header)
              response (if (:error caller)
                         (:error caller)
                         (let [req (try (json/read-str body) (catch Exception _ nil))]
                           (if-not (map? req)
                             (auth-error "invalid_request" "the request body is not a GraphQL request")
                             (execute engine caller {:query (get req "query")
                                                     :variables (get req "variables")
                                                     :operation-name (get req "operationName")}))))]
          {:status 200 :headers {"content-type" "application/graphql-response+json"} :body (json/write-ordered response)})))))
