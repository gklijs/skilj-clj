(ns wallet.main
  "Runs a few wallet commands against SKILJ_DATABASE_URL (a postgres:// or
  jdbc: URL) and prints the outcomes."
  (:require [skilj.core :as skilj]
            [wallet.core :as wallet]))

(defn -main [& _]
  (let [url (or (System/getenv "SKILJ_DATABASE_URL")
                (binding [*out* *err*]
                  (println "set SKILJ_DATABASE_URL, e.g. postgres://postgres:postgres@localhost:5432/wallet")
                  (System/exit 1)))
        app (skilj/start! {:database-url url
                           :client-id "wallet-example"
                           :contexts {wallet/context-name wallet/context}})]
    (try
      (doseq [[command payload] [["Deposit" {:wallet_id "w1" :amount 100}]
                                 ["Withdraw" {:wallet_id "w1" :amount 30}]
                                 ["Withdraw" {:wallet_id "w1" :amount 300}]]]
        (let [{:keys [outcome events kind reason]} (skilj/submit! app "wallet" command payload)]
          (println command payload "->" outcome
                   (if (= :accepted outcome) (mapv :sequence events) (str kind ": " reason)))))
      (println "balance of w1:" (:state (skilj/projection app "wallet" "Balance" "w1")))
      (finally
        (skilj/stop! app)))))
