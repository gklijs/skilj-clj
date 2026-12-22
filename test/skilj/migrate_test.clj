(ns skilj.migrate-test
  (:require [clojure.test :refer [deftest is]]
            [skilj.migrate :as migrate]))

(deftest migrations-are-skiljs
  (let [ms (migrate/migrations)]
    (is (= (range 1 13) (map :version ms)))
    (is (= "init" (:description (first ms))))
    (is (= "add bounded context template" (:description (second ms))))
    (is (= "ffe8e16da0259d475cf7c17bac0dcfdcc3b1d358876"
           (subs (apply str (map #(format "%02x" (bit-and % 0xff)) (:checksum (first ms)))) 0 43))
        "the checksum sqlx recorded for skilj's 0001_init.sql")))

