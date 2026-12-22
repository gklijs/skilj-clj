(ns skilj.cron-test
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [skilj.cron :as cron])
  (:import (java.time Instant)))

(defn- fixture []
  ;; expression, instant, parses?, next occurrence, latest occurrence - an
  ;; expression may contain tabs, so the last four columns are split off the right.
  (->> (slurp (io/resource "skilj/cron_occurrences.tsv"))
       str/split-lines
       (remove #(str/starts-with? % "#"))
       (map (fn [line]
              (let [cols (str/split line #"\t" -1)
                    [instant valid nxt latest] (take-last 4 cols)]
                [(str/join "\t" (drop-last 4 cols)) instant valid nxt latest])))))

(defn- show [^Instant t] (if t (str t) "none"))

(deftest evaluates-like-jiff-cron
  (let [cases (fixture)]
    (is (< 1500 (count cases)))
    (doseq [[expr instant valid nxt latest] cases
            :let [t (Instant/parse instant)]]
      (is (= (= "true" valid) (cron/valid? expr)) (pr-str expr))
      (is (= nxt (show (cron/next-occurrence-after expr t))) (str (pr-str expr) " after " instant))
      (is (= latest (show (cron/latest-occurrence-at-or-before expr t)))
          (str (pr-str expr) " at or before " instant)))))

(deftest days-of-week-start-on-sunday
  (testing "1 is Sunday, 7 Saturday; 2026-12-22 is a Tuesday"
    (let [t (Instant/parse "2026-12-22T10:00:00Z")]
      (is (= "2026-12-27T00:00:00Z" (str (cron/next-occurrence-after "0 0 0 * * 1" t))))
      (is (= "2026-12-26T00:00:00Z" (str (cron/next-occurrence-after "0 0 0 * * 7" t)))))))
