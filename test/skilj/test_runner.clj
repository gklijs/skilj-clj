(ns skilj.test-runner
  (:require [clojure.test :as t]))

(def test-namespaces
  '[skilj.query-test
    skilj.json-test
    skilj.migrate-test
    skilj.schema-test
    skilj.projections-test
    skilj.cron-test
    skilj.tokens-test
    skilj.integration-test])

(defn run [& _]
  (apply require test-namespaces)
  (let [{:keys [fail error]} (apply t/run-tests test-namespaces)]
    (shutdown-agents)
    (System/exit (if (zero? (+ fail error)) 0 1))))

(defn -main [& args] (apply run args))
