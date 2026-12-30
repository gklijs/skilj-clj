(ns skilj.filters-test
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [skilj.fields :as fields]
            [skilj.filters :as f]
            [skilj.json :as json]))

(def ^:private schema
  (json/write-str {"type" "object"
                   "properties" {"name" {"type" "string"} "n" {"type" "integer"} "ok" {"type" "boolean"}
                                 "at" {"type" "string" "format" "date-time"} "day" {"type" "string" "format" "date"}
                                 "where" {"type" "string" "format" "geo-point"} "hue" {"type" "string" "format" "color"}
                                 "ip" {"type" "string" "format" "ip"} "labels" {"type" "array" "items" {"type" "string"}}
                                 "address" {"$ref" "#/definitions/Address"}}
                   "definitions" {"Address" {"type" "object" "properties" {"country" {"type" "string"}}}}}))

(defn- filter-of [field op value] {:field field :operator (f/operators op) :value value})

(deftest operators-follow-the-field-schema
  (is (f/valid? schema []))
  (is (f/valid? schema [(filter-of "name" "is_like" "a%") (filter-of "n" "greater_than" "1")
                        (filter-of "address.country" "equals" "NL") (filter-of "labels" "contains" "x")
                        (filter-of "at" "less_than" "2026-01-01T00:00:00Z") (filter-of "where" "near" "1,2,3")
                        (filter-of "hue" "similar_color" "#000000,10") (filter-of "ip" "in_subnet" "10.0.0.0/8")
                        (filter-of "ok" "in" "true")]))
  (testing "refused"
    (is (not (f/valid? schema [(filter-of "name" "greater_than" "a")])))
    (is (not (f/valid? schema [(filter-of "n" "contains" "1")])))
    (is (not (f/valid? schema [(filter-of "address" "equals" "x")])))
    (is (not (f/valid? schema [(filter-of "nope" "equals" "x")])))
    (is (not (f/valid? schema [(filter-of "labels" "equals" "x")])))
    (is (not (f/valid? schema (repeat 33 (filter-of "name" "equals" "a")))))
    (is (not (f/valid? schema [(filter-of "name" "is_like" (apply str (repeat 1025 "a")))])))))

(deftest filters-match-as-skilj-matches-them
  (let [payload (json/write-str {"name" "Ada Lovelace" "n" 7 "ok" true "at" "2026-03-01T10:00:00+01:00"
                                 "day" "2026-03-01" "where" "52.37,4.89" "hue" "#ff0000" "ip" "10.1.2.3"
                                 "labels" ["a" "b"] "address" {"country" "NL"}})
        m? (fn [& fs] (f/matches? payload fs))]
    (is (m? (filter-of "name" "is_like" "Ada%")))
    (is (m? (filter-of "name" "is_like" "_da Love_ace")))
    (is (not (m? (filter-of "name" "is_like" "Ada"))))
    (is (m? (filter-of "name" "contains" "Love")))
    (is (m? (filter-of "n" "greater_than" "6.5") (filter-of "n" "less_than" "8") (filter-of "n" "equals" "7.0")))
    (is (not (m? (filter-of "n" "equals" " 7"))) "Rust's parse doesn't trim")
    (is (m? (filter-of "n" "in" "1,7")))
    (is (m? (filter-of "ok" "equals" "true") (filter-of "ok" "in" "false,true")))
    (is (m? (filter-of "at" "less_than" "2026-03-01T09:30:00Z")))
    (is (m? (filter-of "day" "greater_than" "2026-02-28")))
    (is (m? (filter-of "where" "near" "52.36,4.90,2000")))
    (is (not (m? (filter-of "where" "near" "51.0,4.90,2000"))))
    (is (m? (filter-of "hue" "similar_color" "#fe0101,5")))
    (is (m? (filter-of "ip" "in_subnet" "10.0.0.0/8")))
    (is (not (m? (filter-of "ip" "in_subnet" "10.2.0.0/16"))))
    (is (m? (filter-of "labels" "contains" "b")))
    (is (m? (filter-of "address.country" "equals" "NL")))
    (is (not (m? (filter-of "missing" "equals" "x"))))))

(defn- ref-chain-defs [hops leaf]
  (into {(str "D" (dec hops)) leaf}
        (for [i (range (dec hops))]
          [(str "D" i) {"$ref" (str "#/definitions/D" (inc i))}])))

(defn- chain-schema [hops leaf]
  (let [defs (assoc (ref-chain-defs hops leaf)
                    "Box" {"type" "object"
                           "properties" {"x" {"$ref" "#/definitions/D0"}}})]
    {"type" "object"
     "properties" {"id" {"type" "string"}
                   "x" {"$ref" "#/definitions/D0"}
                   "box" {"$ref" "#/definitions/Box"}}
     "definitions" defs}))

(defn- all-validators-accept? [parsed field expected-kind filter-op]
  (let [text (json/write-str parsed)]
    (and (= expected-kind (fields/field-kind parsed field))
         (fields/valid-tag-mappings? parsed [{:key "k" :field field}])
         (fields/valid-private-fields? parsed [{:field field :kind "own"}])
         (fields/valid-private-fields? parsed [{:field "id" :kind "addressed" :addressee-field field}])
         (if (= {:scalar "string"} expected-kind)
           (fields/valid-sensitive-fields? parsed [{:field field :subject-field "id"}])
           true)
         (boolean (f/valid? text [(filter-of field filter-op "v")])))))

(defn- all-validators-reject? [parsed field filter-op]
  (let [text (json/write-str parsed)]
    (and (nil? (fields/field-kind parsed field))
         (not (fields/valid-tag-mappings? parsed [{:key "k" :field field}]))
         (not (fields/valid-private-fields? parsed [{:field field :kind "own"}]))
         (not (fields/valid-private-fields? parsed [{:field "id" :kind "addressed" :addressee-field field}]))
         (not (fields/valid-sensitive-fields? parsed [{:field field :subject-field "id"}]))
         (not (f/valid? text [(filter-of field filter-op "v")])))))

(deftest ref-depth-cycles-and-prefix-matching
  (testing "7-hop leaf chains are accepted for scalar, array-of-scalar, and dotted paths"
    (let [scalar-7 (chain-schema 7 {"type" "string"})
          list-7 (chain-schema 7 {"type" "array" "items" {"type" "string"}})
          date-7 (chain-schema 7 {"type" "string" "format" "date-time"})]
      (is (= {:scalar "string"}
             (fields/classify (get-in scalar-7 ["properties" "x"]) (get scalar-7 "definitions"))))
      (is (= :list
             (fields/classify (get-in list-7 ["properties" "x"]) (get list-7 "definitions"))))
      (is (all-validators-accept? scalar-7 "x" {:scalar "string"} "equals"))
      (is (all-validators-accept? scalar-7 "box.x" {:scalar "string"} "equals"))
      (is (all-validators-accept? list-7 "x" :list "contains"))
      (is (all-validators-accept? list-7 "box.x" :list "contains"))
      (is (f/valid? (json/write-str date-7) [(filter-of "x" "greater_than" "2026-01-01T00:00:00Z")]))
      (is (f/valid? (json/write-str date-7) [(filter-of "box.x" "greater_than" "2026-01-01T00:00:00Z")]))))

  (testing "8-hop leaf chains are rejected without StackOverflowError"
    (let [scalar-8 (chain-schema 8 {"type" "string"})
          list-8 (chain-schema 8 {"type" "array" "items" {"type" "string"}})]
      (is (nil? (fields/classify (get-in scalar-8 ["properties" "x"]) (get scalar-8 "definitions"))))
      (is (nil? (fields/classify (get-in list-8 ["properties" "x"]) (get list-8 "definitions"))))
      (is (all-validators-reject? scalar-8 "x" "equals"))
      (is (all-validators-reject? scalar-8 "box.x" "equals"))
      (is (all-validators-reject? list-8 "x" "contains"))
      (is (all-validators-reject? list-8 "box.x" "contains"))))

  (testing "direct and indirect $ref cycles are rejected without StackOverflowError"
    (let [direct {"type" "object"
                  "properties" {"id" {"type" "string"}
                                "x" {"$ref" "#/definitions/A"}
                                "box" {"$ref" "#/definitions/Box"}}
                  "definitions" {"A" {"$ref" "#/definitions/A"}
                                 "Box" {"type" "object"
                                        "properties" {"x" {"$ref" "#/definitions/A"}}}}}
          indirect {"type" "object"
                    "properties" {"id" {"type" "string"}
                                  "x" {"$ref" "#/definitions/A"}
                                  "box" {"$ref" "#/definitions/Box"}}
                    "definitions" {"A" {"$ref" "#/definitions/B"}
                                   "B" {"$ref" "#/definitions/A"}
                                   "Box" {"type" "object"
                                          "properties" {"x" {"$ref" "#/definitions/A"}}}}}]
      (is (nil? (fields/classify {"$ref" "#/definitions/A"} (get direct "definitions"))))
      (is (all-validators-reject? direct "x" "equals"))
      (is (all-validators-reject? direct "box.x" "equals"))
      (is (nil? (fields/classify {"$ref" "#/definitions/A"} (get indirect "definitions"))))
      (is (all-validators-reject? indirect "x" "equals"))
      (is (all-validators-reject? indirect "box.x" "equals"))))

  (testing "multi-hop outer alias is rejected to match Rust resolve_field"
    (let [multi-outer {"type" "object"
                       "properties" {"id" {"type" "string"}
                                     "alias" {"$ref" "#/definitions/Alias"}}
                       "definitions" {"Alias" {"$ref" "#/definitions/Box"}
                                      "Box" {"type" "object"
                                             "properties" {"x" {"type" "string"}}}}}]
      (is (all-validators-reject? multi-outer "alias.x" "equals"))))

  (testing "RFC 6901 ~1 and ~0 unescaping works for '#/definitions/' top-level and dotted refs"
    (let [escaped {"type" "object"
                   "properties" {"id" {"type" "string"}
                                 "slash" {"$ref" "#/definitions/A~1B"}
                                 "tilde" {"$ref" "#/definitions/A~0B"}
                                 "order" {"$ref" "#/definitions/~01"}
                                 "box" {"$ref" "#/definitions/Box~1One"}
                                 "tbox" {"$ref" "#/definitions/Box~01"}}
                   "definitions" {"A/B" {"type" "string"}
                                  "A~B" {"type" "string"}
                                  "~1" {"type" "string"}
                                  "Box/One" {"type" "object"
                                             "properties" {"x" {"$ref" "#/definitions/A~0B"}}}
                                  "Box~1" {"type" "object"
                                           "properties" {"y" {"$ref" "#/definitions/~01"}}}}}
          wrong-order {"type" "object"
                       "properties" {"id" {"type" "string"}
                                     "order" {"$ref" "#/definitions/~01"}}
                       "definitions" {"/" {"type" "string"}}}]
      (is (all-validators-accept? escaped "slash" {:scalar "string"} "equals"))
      (is (all-validators-accept? escaped "tilde" {:scalar "string"} "equals"))
      (is (all-validators-accept? escaped "order" {:scalar "string"} "equals"))
      (is (all-validators-accept? escaped "box.x" {:scalar "string"} "equals"))
      (is (all-validators-accept? escaped "tbox.y" {:scalar "string"} "equals"))
      (is (all-validators-reject? wrong-order "order" "equals"))))

  (testing "non-'#/definitions/' prefixes, multi-segment refs, empty names, and bad $ref with type are rejected"
    (let [defs {"Str" {"type" "string"}
                "extra" {"type" "string"}
                "" {"type" "string"}
                "Box" {"type" "object" "properties" {"x" {"type" "string"}}}}
          outer-defs {"Box" {"type" "object" "properties" {"x" {"type" "string"}}}
                      "extra" {"type" "object" "properties" {"x" {"type" "string"}}}
                      "" {"type" "object" "properties" {"x" {"type" "string"}}}}]
      (doseq [bad-ref ["#/$defs/Str"
                       "https://example.com/definitions/Str"
                       "other.json#/definitions/Str"
                       "#/definitions/Str/extra"
                       "#/definitions/"
                       "#/other/Str"]]
        (let [top-schema {"type" "object"
                          "properties" {"id" {"type" "string"}
                                        "x" {"$ref" bad-ref}}
                          "definitions" defs}
              typed-schema {"type" "object"
                            "properties" {"id" {"type" "string"}
                                          "x" {"$ref" bad-ref "type" "string"}}
                            "definitions" defs}
              dotted-schema {"type" "object"
                             "properties" {"id" {"type" "string"}
                                           "box" {"$ref" "#/definitions/Box"}}
                             "definitions" (assoc defs "Box" {"type" "object"
                                                              "properties" {"x" {"$ref" bad-ref "type" "string"}}})}
              outer-bad-ref (str/replace bad-ref "Str" "Box")
              outer-bad-schema {"type" "object"
                                "properties" {"id" {"type" "string"}
                                              "box" {"$ref" outer-bad-ref}}
                                "definitions" outer-defs}]
          (is (all-validators-reject? top-schema "x" "equals") bad-ref)
          (is (all-validators-reject? typed-schema "x" "equals") (str bad-ref " with type"))
          (is (all-validators-reject? dotted-schema "box.x" "equals") (str bad-ref " dotted"))
          (is (all-validators-reject? outer-bad-schema "box.x" "equals") (str outer-bad-ref " outer dotted"))))
      (let [non-str-ref {"type" "object"
                         "properties" {"id" {"type" "string"}
                                       "x" {"$ref" 123 "type" "string"}
                                       "box" {"$ref" "#/definitions/Box"}}
                         "definitions" (assoc defs "Box" {"type" "object"
                                                          "properties" {"x" {"$ref" 123 "type" "string"}}})}
            non-map-defs {"type" "object"
                          "properties" {"id" {"type" "string"}
                                        "x" {"$ref" "#/definitions/Str"}
                                        "box" {"$ref" "#/definitions/Box"}}
                          "definitions" ["not-a-map"]}
            non-map-def-entry {"type" "object"
                               "properties" {"id" {"type" "string"}
                                             "x" {"$ref" "#/definitions/Bad"}}
                               "definitions" {"Bad" "not-a-map"}}]
        (is (all-validators-reject? non-str-ref "x" "equals"))
        (is (all-validators-reject? non-str-ref "box.x" "equals"))
        (is (all-validators-reject? non-map-defs "x" "equals"))
        (is (all-validators-reject? non-map-defs "box.x" "equals"))
        (is (all-validators-reject? non-map-def-entry "x" "equals"))))))
