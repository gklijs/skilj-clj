(ns skilj.projections-test
  (:require [clojure.test :refer [deftest is testing]]
            [skilj.projections :as projections]))

(deftest partition-for-key-is-skiljs-fnv1a
  (testing "64-bit FNV-1a, taken unsigned, mod the count"
    ;; FNV-1a 64: "" = 0xcbf29ce484222325, "a" = 0xaf63dc4c8601ec8c, "foobar" = 0x85944171f73967e8
    (is (= [1 0 0 1 3] (map #(projections/partition-for-key % 4) ["" "a" "foobar" "w1" "wället-é"])))
    (is (= [2 5 6 1 3] (map #(projections/partition-for-key % 7) ["" "a" "foobar" "w1" "wället-é"]))))
  (testing "one partition holds every key"
    (is (zero? (projections/partition-for-key "anything" 1)))))

(deftest partition-lock-key-is-skiljs
  (is (= "projection_partition:wallet:Activity:3" (projections/partition-lock-key "wallet" "Activity" 3))))

(deftest partition-count-defaults-to-one
  (is (= 1 (projections/partition-count {})))
  (is (= 4 (projections/partition-count {:partition-count 4}))))
