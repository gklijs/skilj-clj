(ns wallet.core
  "The wallet bounded context of skilj's Rust project template
  (templates/skilj-template/src/wallet), in Clojure. It registers the same
  types with the same schemas and folds the same Balance projection, so this
  and the Rust template can serve one database side by side."
  (:require [skilj.core :as skilj]))

(def context-name "wallet")

(def ^:private wallet-tag [{:key "wallet" :field "wallet_id"}])

(defn- payload-schema
  "The schema text schemars generates for a `{wallet_id: String, amount:
  i64}` struct, verbatim, so registration matches the Rust template's."
  [title]
  (str "{\"$schema\":\"https://json-schema.org/draft/2020-12/schema\",\"title\":\"" title
       "\",\"type\":\"object\",\"properties\":{\"wallet_id\":{\"type\":\"string\"},"
       "\"amount\":{\"type\":\"integer\",\"format\":\"int64\"}},\"required\":[\"wallet_id\",\"amount\"]}"))

(defn balance-of [events]
  (reduce (fn [balance {:keys [event-type payload]}]
            (case event-type
              "Deposited" (+ balance (:amount payload))
              "Withdrawn" (- balance (:amount payload))
              balance))
          0 events))

(defn decide-deposit [{:keys [wallet_id amount]} _events _ctx]
  (if (<= amount 0)
    (skilj/reject "invalid_amount" "deposit amount must be positive")
    (skilj/accept (skilj/event "Deposited" {:wallet_id wallet_id :amount amount}))))

(defn decide-withdraw [{:keys [wallet_id amount]} events _ctx]
  (let [balance (balance-of events)]
    (cond
      (<= amount 0)
      (skilj/reject "invalid_amount" "withdrawal amount must be positive")

      (> amount balance)
      (skilj/reject "insufficient_funds"
                    (str "wallet " wallet_id " has balance " balance ", cannot withdraw " amount))

      :else
      (skilj/accept (skilj/event "Withdrawn" {:wallet_id wallet_id :amount amount})))))

(def context
  {:event-types
   [{:name "Deposited" :schema (payload-schema "DepositedPayload") :tag-mappings wallet-tag}
    {:name "Withdrawn" :schema (payload-schema "WithdrawnPayload") :tag-mappings wallet-tag}]

   :command-types
   [{:name "Deposit" :schema (payload-schema "DepositPayload") :tag-mappings wallet-tag
     :rest-trigger-allowed true
     :decide decide-deposit}
    {:name "Withdraw" :schema (payload-schema "WithdrawPayload") :tag-mappings wallet-tag
     :rest-trigger-allowed true
     :decide decide-withdraw}]

   :projections
   [{:name "Balance"
     :sync true
     :schema (str "{\"$schema\":\"https://json-schema.org/draft/2020-12/schema\",\"title\":\"BalanceState\","
                  "\"type\":\"object\",\"properties\":{\"balance\":{\"type\":\"integer\",\"format\":\"int64\"}},"
                  "\"required\":[\"balance\"]}")
     :consumes #{"Deposited" "Withdrawn"}
     :initial {:balance 0}
     :keys (fn [event] [(-> event :payload :wallet_id)])
     :project (fn [state {:keys [event-type payload]}]
                (case event-type
                  "Deposited" (update state :balance + (:amount payload))
                  "Withdrawn" (update state :balance - (:amount payload))))}]})
