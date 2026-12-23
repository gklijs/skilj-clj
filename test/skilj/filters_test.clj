(ns skilj.filters-test
  (:require [clojure.test :refer [deftest is testing]]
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
