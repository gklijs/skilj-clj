(ns wallet.doctor
  "The wallet's doctor (see skilj.doctor): whether its declarations will
  work, checked before it starts and writing nothing. It checks DATABASE_URL,
  or SKILJ_DATABASE_URL as the example does; with neither, only what needs no
  database.

    clojure -M:example-doctor --format json"
  (:require [skilj.doctor :as doctor]
            [wallet.core :as wallet]))

(defn -main [& args]
  (System/exit (doctor/run args {:database-url (System/getenv "SKILJ_DATABASE_URL")
                                 :contexts {wallet/context-name wallet/context}})))
