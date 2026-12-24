(ns skilj.graphql.limits
  "skilj-graphql's per-request bounds on `/graphql` (`GraphqlLimits`,
  docs/architecture.md §72): body size, query depth, query complexity, and
  how many expensive list fields one request may select.

  The checks run in skilj's order: the expensive-field budget (a bounded
  walk of the whole document, refusing fragment bombs and cycles with
  `query_too_complex`, and an operation selecting too many expensive fields
  with `query_too_expensive`), then async-graphql's complexity and depth
  limits, both measured over every operation and fragment of the document."
  (:require [skilj.graphql.federation :as federation])
  (:import (graphql.language Document Field FragmentDefinition FragmentSpread InlineFragment
                             OperationDefinition SelectionSet)))

(def defaults
  "skilj's `GraphqlLimits::default()`."
  {:max-request-body-bytes (* 2 1024 1024)
   :max-depth 24
   :max-complexity 2000
   :max-expensive-fields 10
   :max-subscriptions-per-connection 100
   :websocket-init-timeout (java.time.Duration/ofSeconds 10)
   :websocket-ping-interval (java.time.Duration/ofSeconds 30)})

(def expensive-fields
  "skilj's `EXPENSIVE_FIELDS`: the fields whose cost scales with stored
  history rather than with the query itself."
  #{"queryEvents" "searchUsedTags" "countEvents" "fetchCommands" "projection" "parkedDeliveries"
    "commandProposals" "dryRunCommand" "capabilityHistory" "_entities"})

(def ^:private expensive-under
  "The expensive fields as a prefix names them; `_entities` never has one."
  (memoize (fn [prefix] (into #{} (map #(if (= "_entities" %) % (federation/root-name prefix %))) expensive-fields))))

(defn of
  "The limits an engine was started with, over skilj's defaults, with the
  expensive fields under its names."
  [engine]
  (assoc (merge defaults (:graphql-limits engine))
         :expensive-fields (expensive-under (federation/prefix-of engine))))

(def ^:private max-expanded-selections 10000)
(def ^:private max-recursive-depth 32)

(defn- fragments-of [^Document document]
  (into {} (map (fn [^FragmentDefinition f] [(.getName f) f]))
        (.getDefinitionsOfType document FragmentDefinition)))

(defn- selections [^SelectionSet set]
  (if set (.getSelections set) []))

(defn- budget-error [code message]
  (ex-info message {::code code ::message message}))

(defn- count-expensive
  "skilj's `count_expensive`: an iterative walk of `set`, fragments expanded,
  visiting at most what `remaining` (a volatile, shared across the document)
  allows, and no deeper than skilj's recursive depth."
  [fragments ^SelectionSet set expensive remaining]
  (loop [stack (list [set 0]) n 0]
    (if-let [[set depth] (first stack)]
      (do
        (when (> depth max-recursive-depth)
          (throw (budget-error "query_too_complex" "query fragment depth exceeds the document budget")))
        (let [[n pushed]
              (reduce (fn [[n pushed] selection]
                        (when (zero? @remaining)
                          (throw (budget-error "query_too_complex" "query fragment expansion exceeds the document budget")))
                        (vswap! remaining dec)
                        (condp instance? selection
                          Field (let [^Field f selection
                                      n (cond-> n (contains? expensive (.getName f)) inc)]
                                  [n (if (seq (selections (.getSelectionSet f)))
                                       (conj pushed [(.getSelectionSet f) (inc depth)])
                                       pushed)])
                          InlineFragment [n (conj pushed [(.getSelectionSet ^InlineFragment selection) (inc depth)])]
                          FragmentSpread [n (if-let [^FragmentDefinition d (fragments (.getName ^FragmentSpread selection))]
                                              (conj pushed [(.getSelectionSet d) (inc depth)])
                                              pushed)]
                          [n pushed]))
                      [n []] (selections set))]
          ;; Rust's stack pops the last selection set pushed first.
          (recur (into (rest stack) pushed) n)))
      n)))

(defn- measure
  "async-graphql's `ComplexityCalculate` and `DepthCalculate` over the whole
  document (every fragment definition, then every operation, fragments
  expanded inline): `[complexity depth]`. `__typename` isn't counted."
  [^Document document fragments]
  (let [complexity (volatile! 0) depth (volatile! 0)]
    (letfn [(walk [^SelectionSet set level]
              (doseq [selection (selections set)]
                (condp instance? selection
                  Field (let [^Field f selection]
                          (when-not (= "__typename" (.getName f))
                            (vswap! complexity inc)
                            (vswap! depth max (inc level))
                            (walk (.getSelectionSet f) (inc level))))
                  InlineFragment (walk (.getSelectionSet ^InlineFragment selection) level)
                  FragmentSpread (when-let [^FragmentDefinition d (fragments (.getName ^FragmentSpread selection))]
                                   (walk (.getSelectionSet d) level))
                  nil)))]
      (doseq [^FragmentDefinition f (vals fragments)] (walk (.getSelectionSet f) 0))
      (doseq [^OperationDefinition o (.getDefinitionsOfType document OperationDefinition)]
        (walk (.getSelectionSet o) 0)))
    [@complexity @depth]))

(defn violation
  "The first bound the request `query` breaks, as `[code message]` (`code`
  nil for async-graphql's own, uncoded, limits), or nil. A query that
  doesn't parse breaks none; execution reports it."
  [limits ^String query]
  (when-let [^Document document (try (.parseDocument (graphql.parser.Parser.) (str query))
                                     (catch Exception _ nil))]
    (let [{:keys [max-expensive-fields max-complexity max-depth] expensive :expensive-fields
           :or {expensive expensive-fields}} limits
          fragments (fragments-of document)
          remaining (volatile! max-expanded-selections)]
      (try
        (doseq [^OperationDefinition o (.getDefinitionsOfType document OperationDefinition)]
          (let [n (count-expensive fragments (.getSelectionSet o) expensive remaining)]
            (when (> n max-expensive-fields)
              (throw (budget-error "query_too_expensive"
                                   (str "this query selects " n " expensive fields; at most "
                                        max-expensive-fields " are allowed per request"))))))
        ;; Validation also visits definitions that no operation selects.
        (doseq [^FragmentDefinition f (vals fragments)]
          (count-expensive fragments (.getSelectionSet f) expensive remaining))
        (let [[complexity depth] (measure document fragments)]
          (cond
            (> complexity max-complexity) [nil "Query is too complex."]
            (> depth max-depth) [nil "Query is nested too deep."]))
        (catch clojure.lang.ExceptionInfo e
          (let [{::keys [code message]} (ex-data e)]
            (if code [code message] (throw e))))))))
