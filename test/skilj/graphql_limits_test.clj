(ns skilj.graphql-limits-test
  "skilj.graphql.limits against skilj-graphql's own cases (limits.rs)."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [skilj.graphql.limits :as limits]))

(defn- refusal [query & [overrides]]
  (limits/violation (merge limits/defaults overrides) query))

(defn- expensive-count
  "How many expensive fields the costliest operation selects: the smallest
  `:max-expensive-fields` that lets `query` through."
  [query]
  (first (for [n (range 0 50) :when (nil? (refusal query {:max-expensive-fields n}))] n)))

(deftest aliases-and-fragment-spreads-each-count
  (is (= 2 (expensive-count "{ a: countEvents b: countEvents boundedContexts }")))
  (is (= 4 (expensive-count "{ ...F ...F } fragment F on Query { queryEvents fetchCommands }")))
  (is (= 1 (expensive-count "{ ... on Query { projection } }")))
  (is (= 2 (expensive-count "{ a: dryRunCommand(b: \"bc\") b: dryRunCommand(b: \"bc\") }")))
  (is (= 3 (expensive-count "{ a: dryRunCommand b: capabilityHistory(roleId: \"1\") c: countEvents }")))
  (is (= 1 (expensive-count "{ boundedContexts { projection { x } } }")) "a nested field counts too")
  (is (= 2 (expensive-count "{ queryEvents _entities }"))))

(deftest the-first-operation-over-the-budget-is-refused
  (is (= ["query_too_expensive" "this query selects 2 expensive fields; at most 1 are allowed per request"]
         (refusal "query A { countEvents } query B { a: countEvents b: countEvents }" {:max-expensive-fields 1})))
  (is (= ["query_too_expensive" "this query selects 11 expensive fields; at most 10 are allowed per request"]
         (refusal (str "{ " (str/join " " (for [i (range 11)] (str "a" i ": countEvents"))) " }")))))

(defn- fragment-bomb [leaf]
  (str "{ ...F0 }\n"
       (str/join (for [i (range 20)]
                   (str "fragment F" i " on Query { "
                        (if (= i 19) leaf (str/join (repeat 6 (str "...F" (inc i) " "))))
                        " }\n")))))

(deftest fragment-bombs-and-cycles-fail-closed
  (doseq [leaf ["ok" "queryEvents" "unknown"]]
    (is (= ["query_too_complex" "query fragment expansion exceeds the document budget"]
           (refusal (fragment-bomb leaf))))
    (testing "in an operation that isn't selected"
      (is (= "query_too_complex"
             (first (refusal (str/replace-first (fragment-bomb leaf) "{ ...F0 }" "query Safe { ok } query Bomb { ...F0 }")))))))
  (testing "in fragments no operation selects"
    (is (= "query_too_complex" (first (refusal (str/replace-first (fragment-bomb "ok") "{ ...F0 }" "{ ok }"))))))
  (is (= ["query_too_complex" "query fragment depth exceeds the document budget"]
         (refusal "{ ...A } fragment A on Query { ...B } fragment B on Query { ...A }"))))

(deftest depth-and-complexity
  (let [nested (fn [n] (str (str/join (repeat n "{ a ")) "{ b }" (str/join (repeat n " }"))))]
    (is (nil? (refusal (nested 23))) "24 levels of fields")
    (is (= [nil "Query is nested too deep."] (refusal (nested 24))))
    (is (nil? (refusal (str "{ " (str/join " " (repeat 23 "a {")) " __typename " (str/join (repeat 23 "}")) " }")))
        "__typename isn't a level"))
  (let [wide (fn [n] (str "{ " (str/join " " (for [i (range n)] (str "f" i))) " }"))]
    (is (nil? (refusal (wide 2000))))
    (is (= [nil "Query is too complex."] (refusal (wide 2001))))
    (is (nil? (refusal (str "{ " (str/join " " (repeat 2001 "__typename")) " }")))))
  (testing "fragments count where they are defined and where they are spread"
    (is (= [nil "Query is too complex."] (refusal "{ ...F ...F } fragment F on Query { a b }" {:max-complexity 5})))
    (is (nil? (refusal "{ ...F ...F } fragment F on Query { a b }" {:max-complexity 6}))))
  (testing "complexity is checked before depth"
    (is (= [nil "Query is too complex."] (refusal "{ a { b { c } } }" {:max-complexity 2 :max-depth 1}))))
  (is (nil? (refusal "{ not parsing")) "execution reports a parse error"))
