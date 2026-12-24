(ns skilj.slow-commands-test
  (:require [clojure.test :refer [deftest is]]
            [skilj.slow-commands :as slow]))

(deftest a-slow-command-warns-once-per-kind-and-interval-and-counts-the-rest
  ;; skilj's own test of the bookkeeping, step for step.
  (let [k (fn [command kind] ["bank" command kind])
        start 5
        at #(+ start (* % 1000000000))
        [_ results] (reduce (fn [[m results] [key now]]
                              (let [[m' more] (slow/due m key now)] [m' (conj results more)]))
                            [{} []]
                            [[(k "Withdraw" :read) start]
                             [(k "Withdraw" :read) (at 1)]
                             [(k "Withdraw" :read) (at 2)]
                             ;; another command type, or the other kind, has its own minute
                             [(k "Deposit" :read) (at 3)]
                             [(k "Withdraw" :decide) (at 3)]
                             [(k "Withdraw" :read) (at 60)]
                             [(k "Withdraw" :read) (at 61)]])]
    (is (= [0 nil nil 0 0 2 nil] results))))

(deftest thresholds-from-start-options
  (is (= [250000000 10000000] ((juxt :read :decide) (slow/warnings {}))) "skilj's defaults")
  (is (= [nil nil] ((juxt :read :decide) (slow/warnings {:slow-command-read-warning nil
                                                         :slow-command-decide-warning nil})))
      "nil never warns")
  (is (= [1000000 0] ((juxt :read :decide) (slow/warnings {:slow-command-read-warning (java.time.Duration/ofMillis 1)
                                                           :slow-command-decide-warning java.time.Duration/ZERO}))))
  (is (= :invalid-config (:skilj/error (ex-data (try (slow/warnings {:slow-command-read-warning 250})
                                                     (catch clojure.lang.ExceptionInfo e e)))))))
