(ns skilj.json-test
  (:require [clojure.java.io]
            [clojure.string]
            [clojure.test :refer [deftest is]]
            [skilj.query]
            [skilj.json :as json]))

(deftest writes-like-serde-json
  (is (= "{\"capacity\":2,\"course_id\":\"c1\"}" (json/write-str {:course_id "c1" :capacity 2})))
  (is (= "{\"a\":{\"x\":[1,{\"b\":null,\"c\":true}],\"y\":\"z\"}}"
         (json/write-str {"a" {:y "z" :x [1 {:c true :b nil}]}})))
  (is (= "{\"B\":1,\"a\":2}" (json/write-str {:a 2 :B 1})) "byte order: upper case first"))

(deftest reads-both-ways
  (is (= {"a" 1} (json/read-str "{\"a\":1}")))
  (is (= {:a 1} (json/read-keywordized "{\"a\":1}"))))

(deftest numbers-as-serde-json-reads-and-writes-them
  ;; Every line: a literal, the tag value skilj (Rust) derives from it, and the
  ;; payload text it stores - recorded from serde_json as skilj builds it.
  (let [lines (->> (slurp (clojure.java.io/resource "skilj/serde_numbers.tsv"))
                   clojure.string/split-lines
                   (remove #(clojure.string/starts-with? % "#"))
                   (map #(clojure.string/split % #"\t")))]
    (is (< 500 (count lines)))
    (doseq [[literal tag stored] lines
            :let [parsed (json/read-str (str "{\"n\":" literal "}"))]]
      (is (= tag (skilj.query/scalar->string (get parsed "n"))) literal)
      (is (= stored (json/write-str parsed)) literal))))

(deftest clojure-numbers
  (is (= "{\"a\":100.0,\"b\":0.5,\"c\":3,\"d\":1e+21,\"e\":1.5}"
         (json/write-str {:a 100.0 :b 1/2 :c 3 :d 1e21 :e 1.50M}))))
