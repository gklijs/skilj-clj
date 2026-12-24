(ns interop.banking
  "The banking bounded context of skilj's Rust demo (skilj-demo/src/banking.rs),
  declared exactly as Rust registers it, for scripts/interop-with-rust.sh:
  run against a database the Rust demo server also serves.

    clojure -M:test -m interop.banking <database-url> <account> <deposit> <withdraw>
    clojure -M:test -m interop.banking <database-url> token|snapshot <op> ..."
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

(def account-balance-snapshot
  "The demo's AccountBalanceSnapshot: the account's balance, folded from
  every event carrying the account tag."
  {:name "AccountBalanceSnapshot" :tag-key "account" :version 1 :initial {:balance 0}
   :fold (fn [state {:keys [event-type payload]}]
           (case event-type
             "MoneyDeposited" (update state :balance + (:amount payload))
             "MoneyWithdrawn" (update state :balance - (:amount payload))
             state))})

(defn- withdraw-decision [{:keys [account_id amount]} balance]
  (cond
    (<= amount 0) (skilj/reject "invalid_amount" "withdrawal amount must be positive")
    (> amount balance) (skilj/reject "insufficient_funds"
                                     (str "account " account_id " has balance " balance
                                          ", cannot withdraw " amount))
    :else (skilj/accept (skilj/event "MoneyWithdrawn" {:account_id account_id :amount amount}))))

(def context
  {:snapshots [account-balance-snapshot]
   :event-types
   [{:name "MoneyDeposited" :schema (payload-schema "MoneyDepositedPayload") :tag-mappings account-tag
     :external-creation-allowed true}
    {:name "MoneyWithdrawn" :schema (payload-schema "MoneyWithdrawnPayload") :tag-mappings account-tag}]
   :command-types
   [{:name "DepositMoney" :schema (payload-schema "DepositMoneyPayload") :tag-mappings account-tag
     :rest-trigger-allowed true
     :agent-callable true
     :description "Deposits an amount into an account. The amount must be positive and must not overflow the account's balance."
     :rejection-kinds ["invalid_amount"]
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
     :agent-callable true
     :description "Withdraws an amount from an account, when its balance covers it. The amount must be positive."
     :rejection-kinds ["invalid_amount" "insufficient_funds"]
     :decide (fn [p events _] (withdraw-decision p (balance-of events)))}
    ;; The same rule, reading the account's balance through the snapshot.
    {:name "WithdrawMoneyFast" :schema (payload-schema "WithdrawMoneyFastPayload") :tag-mappings account-tag
     :rest-trigger-allowed true
     :consistency-query [(skilj/snapshot-item account-balance-snapshot "account_id")]
     :decide (fn [p _ ctx]
               (withdraw-decision p (or (:balance (skilj/snapshot-state ctx "AccountBalanceSnapshot" (:account_id p))) 0)))}]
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

(defn- snapshot!
  "`catch-up` folds the snapshot here, `row <account>` prints the account's
  stored row, and `fast <account> <amount>` submits WithdrawMoneyFast."
  [app [op account amount]]
  (case op
    "catch-up" (do (skilj/catch-up-snapshots! app) (println "clojure: snapshots caught up"))
    "row" (let [{:keys [state as-of-sequence version]} (skilj/snapshot app "banking" "AccountBalanceSnapshot" account)]
            (println "clojure: snapshot" account "balance" (:balance state) "as of" as-of-sequence "version" version))
    "fast" (let [{:keys [outcome events kind reason]}
                 (skilj/submit! app "banking" "WithdrawMoneyFast" {:account_id account :amount (parse-long amount)})]
             (println "clojure: WithdrawMoneyFast" amount "->" (name outcome)
                      (if (= :accepted outcome) (mapv :sequence events) (str kind ": " reason))))))

(defn -main [url account & [deposit withdraw :as args]]
  (let [app (skilj/start! {:database-url url :client-id "interop-clojure" :background? false
                           :contexts {"banking" context}})]
    (try
      (when (= "token" account) (tokens! app args) (System/exit 0))
      (when (= "snapshot" account) (snapshot! app args) (System/exit 0))
      (doseq [[cmd amount] [["DepositMoney" deposit] ["WithdrawMoney" withdraw]]]
        (let [{:keys [outcome events kind reason]}
              (skilj/submit! app "banking" cmd {:account_id account :amount (parse-long amount)})]
          (println "clojure:" cmd amount "->" (name outcome)
                   (if (= :accepted outcome) (mapv :sequence events) (str kind ": " reason)))))
      (println "clojure: AccountBalance" account "="
               (:balance (:state (skilj/projection app "banking" "AccountBalance" account))))
      (finally (skilj/stop! app)))))
