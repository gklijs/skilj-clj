(ns interop.banking
  "The banking bounded context of skilj's Rust demo (skilj-demo/src/banking.rs),
  declared exactly as Rust registers it, for scripts/interop-with-rust.sh:
  run against a database the Rust demo server also serves.

    clojure -M:test -m interop.banking <database-url> <account> <deposit> <withdraw>"
  (:require [skilj.core :as skilj]))

(defn- payload-schema [title]
  (str "{\"$schema\":\"https://json-schema.org/draft/2020-12/schema\",\"title\":\"" title
       "\",\"type\":\"object\",\"properties\":{\"account_id\":{\"type\":\"string\"},"
       "\"amount\":{\"type\":\"integer\",\"format\":\"int64\"}},\"required\":[\"account_id\",\"amount\"]}"))

(def ^:private account-tag [{:key "account" :field "account_id"}])

(defn- balance-of [events]
  (reduce (fn [b {:keys [event-type payload]}]
            (case event-type
              "MoneyDeposited" (+ b (:amount payload))
              "MoneyWithdrawn" (- b (:amount payload))
              b))
          0 events))

(def context
  {:event-types
   [{:name "MoneyDeposited" :schema (payload-schema "MoneyDepositedPayload") :tag-mappings account-tag}
    {:name "MoneyWithdrawn" :schema (payload-schema "MoneyWithdrawnPayload") :tag-mappings account-tag}]
   :command-types
   [{:name "DepositMoney" :schema (payload-schema "DepositMoneyPayload") :tag-mappings account-tag
     :rest-trigger-allowed true
     :consistency-query [(skilj/nothing)]
     :decide (fn [{:keys [account_id amount]} _ _]
               (if (<= amount 0)
                 (skilj/reject "invalid_amount" "deposit amount must be positive")
                 (skilj/accept (skilj/event "MoneyDeposited" {:account_id account_id :amount amount}))))}
    {:name "WithdrawMoney" :schema (payload-schema "WithdrawMoneyPayload") :tag-mappings account-tag
     :rest-trigger-allowed true
     :decide (fn [{:keys [account_id amount]} events _]
               (let [balance (balance-of events)]
                 (cond
                   (<= amount 0) (skilj/reject "invalid_amount" "withdrawal amount must be positive")
                   (> amount balance) (skilj/reject "insufficient_funds"
                                                    (str "account " account_id " has balance " balance
                                                         ", cannot withdraw " amount))
                   :else (skilj/accept (skilj/event "MoneyWithdrawn" {:account_id account_id :amount amount})))))}]
   :projections
   [{:name "AccountBalance"
     :sync true
     :schema (str "{\"$schema\":\"https://json-schema.org/draft/2020-12/schema\",\"title\":\"AccountBalanceState\","
                  "\"type\":\"object\",\"properties\":{\"balance\":{\"type\":\"integer\",\"format\":\"int64\"}},"
                  "\"required\":[\"balance\"]}")
     :consumes #{"MoneyDeposited" "MoneyWithdrawn"}
     :initial {:balance 0}
     :keys (fn [e] [(-> e :payload :account_id)])
     :project (fn [state {:keys [event-type payload]}]
                (case event-type
                  "MoneyDeposited" (update state :balance + (:amount payload))
                  "MoneyWithdrawn" (update state :balance - (:amount payload))))}]})

(defn -main [url account deposit withdraw]
  (let [app (skilj/start! {:database-url url :client-id "interop-clojure" :background? false
                           :contexts {"banking" context}})]
    (try
      (doseq [[cmd amount] [["DepositMoney" deposit] ["WithdrawMoney" withdraw]]]
        (let [{:keys [outcome events kind reason]}
              (skilj/submit! app "banking" cmd {:account_id account :amount (parse-long amount)})]
          (println "clojure:" cmd amount "->" (name outcome)
                   (if (= :accepted outcome) (mapv :sequence events) (str kind ": " reason)))))
      (println "clojure: AccountBalance" account "="
               (:balance (:state (skilj/projection app "banking" "AccountBalance" account))))
      (finally (skilj/stop! app)))))
