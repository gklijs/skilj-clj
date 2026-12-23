(ns interop.banking
  "The banking bounded context of skilj's Rust demo (skilj-demo/src/banking.rs),
  declared exactly as Rust registers it, for scripts/interop-with-rust.sh:
  run against a database the Rust demo server also serves.

    clojure -M:test -m interop.banking <database-url> <account> <deposit> <withdraw>"
  (:require [skilj.core :as skilj]
            [skilj.tokens]))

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
   [{:name "MoneyDeposited" :schema (payload-schema "MoneyDepositedPayload") :tag-mappings account-tag
     :external-creation-allowed true}
    {:name "MoneyWithdrawn" :schema (payload-schema "MoneyWithdrawnPayload") :tag-mappings account-tag}]
   :command-types
   [{:name "DepositMoney" :schema (payload-schema "DepositMoneyPayload") :tag-mappings account-tag
     :rest-trigger-allowed true
     ;; Reads the account's history, to refuse a deposit its balance can't hold.
     :decide (fn [{:keys [account_id amount]} events _]
               (let [balance (balance-of events)]
                 (cond
                   (<= amount 0) (skilj/reject "invalid_amount" "deposit amount must be positive")
                   (< (- Long/MAX_VALUE balance) amount)
                   (skilj/reject "invalid_amount" (str "deposit of " amount " would overflow account "
                                                       account_id " balance " balance))
                   :else (skilj/accept (skilj/event "MoneyDeposited" {:account_id account_id :amount amount})))))}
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

(defn- tokens!
  "`mint <command type>` prints a new command token's credential, `revoke <id>`
  revokes it, `auth <credential>` prints the token it authenticates as,
  `mint-external` prints a MoneyDeposited external event token's credential,
  `external <credential> <partition> <sequence>` submits a deposit through
  it with that dedupe cursor, and `trigger <credential> <amount> <key>`
  triggers the token's command for account acc with that idempotency key."
  [app [op arg & more]]
  (case op
    "mint" (println (:credential (skilj/create-command-token! app "banking" arg)))
    "revoke" (println "clojure: revoked" (:id (skilj/revoke-token! app arg)))
    "auth" (let [t (skilj.tokens/authenticate (:ds app) arg)]
             (println "clojure: authenticates as" (some-> (:kind t) name) (:command-type t)
                      (some-> (:status t) name)))
    "trigger" (let [[amount key] more
                    {:keys [outcome events sequences]}
                    (skilj/trigger! app arg {:account_id "acc" :amount (parse-long amount)} {:idempotency-key key})]
                (println "clojure: trigger" amount "->" (name outcome) (or (seq (map :sequence events)) sequences)))
    "mint-external" (println (:credential (skilj/create-external-event-token! app "banking" "MoneyDeposited")))
    "external" (let [[partition sequence] more
                     {:keys [outcome event]} (skilj/submit-external-event!
                                              app arg
                                              {:payload {:account_id "ext" :amount 1} :source-content "deposit"
                                               :dedupe {:partition-key partition :sequence (parse-long sequence)}})]
                 (println "clojure: external" sequence "->" (name outcome) (or (:sequence event) "")))))

(defn -main [url account & [deposit withdraw :as args]]
  (let [app (skilj/start! {:database-url url :client-id "interop-clojure" :background? false
                           :contexts {"banking" context}})]
    (try
      (when (= "token" account) (tokens! app args) (System/exit 0))
      (doseq [[cmd amount] [["DepositMoney" deposit] ["WithdrawMoney" withdraw]]]
        (let [{:keys [outcome events kind reason]}
              (skilj/submit! app "banking" cmd {:account_id account :amount (parse-long amount)})]
          (println "clojure:" cmd amount "->" (name outcome)
                   (if (= :accepted outcome) (mapv :sequence events) (str kind ": " reason)))))
      (println "clojure: AccountBalance" account "="
               (:balance (:state (skilj/projection app "banking" "AccountBalance" account))))
      (finally (skilj/stop! app)))))
