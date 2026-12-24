(ns wallet.main
  "Runs a few wallet commands against SKILJ_DATABASE_URL (a postgres:// or
  jdbc: URL) and prints the outcomes. With `--local` (or SKILJ_LOCAL_MODE=1)
  it runs them against local mode's embedded Postgres instead (skilj.local,
  its data kept in SKILJ_LOCAL_DATA_DIR, by default under ~/.local/share),
  started for the run and stopped after it."
  (:require [clojure.string :as str]
            [skilj.core :as skilj]
            [skilj.local :as local]
            [wallet.core :as wallet]))

(defn- local-mode-requested?
  "`--local` or SKILJ_LOCAL_MODE, as skilj's demo server asks for it: never
  inferred from a missing database URL, so a process that forgot its URL
  fails rather than quietly starting a private database."
  [args]
  (or (some #{"--local"} args)
      (contains? #{"1" "true" "yes" "on"} (some-> (System/getenv "SKILJ_LOCAL_MODE") str/lower-case))))

(defn- run [url]
  (let [app (skilj/start! {:database-url url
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

(defn -main [& args]
  (if (local-mode-requested? args)
    (let [_ (when (System/getenv "SKILJ_DATABASE_URL")
              (binding [*out* *err*]
                (println "both local mode and SKILJ_DATABASE_URL are set - local mode wins")))
          pg (local/start! (local/config-from-env))]
      (println "local mode: embedded Postgres at" (local/display-url pg) (str "(data in " (local/data-dir pg) ")"))
      (try (run (local/database-url pg))
           (finally (local/shutdown! pg))))
    (run (or (System/getenv "SKILJ_DATABASE_URL")
             (binding [*out* *err*]
               (println "set SKILJ_DATABASE_URL, e.g. postgres://postgres:postgres@localhost:5432/wallet,"
                        "or pass --local for local mode's embedded Postgres")
               (System/exit 1))))))
