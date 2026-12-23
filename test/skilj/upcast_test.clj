(ns skilj.upcast-test
  "skilj's payload_upcasting.rs cases, those that apply to keyword maps (no
  JSON is parsed or deserialized here, so its two error cases have no
  counterpart)."
  (:require [clojure.test :refer [deftest is]]
            [skilj.core :as skilj]))

(defn- amount->cents [{:keys [amount] :as p}]
  (if (number? amount)
    (-> p (dissoc :amount) (assoc :amount_cents (Math/round (* 100.0 (double amount)))))
    p))

(defn- cents->minor-units [{:keys [amount_cents] :as p}]
  (if (integer? amount_cents)
    (-> p (dissoc :amount_cents) (assoc :amount_in_minor_units amount_cents))
    p))

(def ^:private money-deposited-upcasts [{:to-version 2 :transform amount->cents}])

(def ^:private chained-upcasts
  [{:to-version 2 :transform amount->cents}
   {:to-version 3 :transform cents->minor-units}])

(deftest a-payload-written-before-the-steps-version-gets-the-step-applied
  (is (= {:amount_cents 1250} (skilj/upcast-payload {:amount 12.5} 1 money-deposited-upcasts))))

(deftest a-payload-already-at-the-steps-version-skips-it
  (is (= {:amount_cents 1250} (skilj/upcast-payload {:amount_cents 1250} 2 money-deposited-upcasts))))

(deftest a-payload-written-after-every-step-skips-the-chain
  (is (= {:amount_cents 999} (skilj/upcast-payload {:amount_cents 999} 5 money-deposited-upcasts))))

(deftest an-empty-chain-leaves-the-payload-as-it-is
  (is (= {:amount_cents 42} (skilj/upcast-payload {:amount_cents 42} 1 []))))

(deftest the-oldest-version-runs-every-step-in-order
  (is (= {:amount_in_minor_units 300} (skilj/upcast-payload {:amount 3.0} 1 chained-upcasts))))

(deftest an-intermediate-version-runs-only-the-remaining-steps
  (is (= {:amount_in_minor_units 300} (skilj/upcast-payload {:amount_cents 300} 2 chained-upcasts))))

(deftest the-latest-version-runs-no-steps
  (is (= {:amount_in_minor_units 300}
         (skilj/upcast-payload {:amount_in_minor_units 300} 3 chained-upcasts))))

(deftest the-chain-runs-in-the-order-given
  ;; like skilj, steps aren't sorted: reversed, the second runs first and
  ;; finds no cents yet
  (is (= {:amount_cents 300} (skilj/upcast-payload {:amount 3.0} 1 (vec (reverse chained-upcasts))))))

(deftest an-event-is-upcast-from-its-metadata-version
  (let [event {:event-type "MoneyDeposited" :payload {:amount 1.5} :payload-json "{\"amount\":1.5}"
               :metadata {:version 1}}
        upcast (skilj/upcast event chained-upcasts)]
    (is (= {:amount_in_minor_units 150} (:payload upcast)))
    (is (= "{\"amount\":1.5}" (:payload-json upcast)) "the stored JSON stays as written")
    (is (= event (skilj/upcast event [])))))
