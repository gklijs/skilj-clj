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
    skilj.filters-test
    skilj.rest-body-test
    skilj.access-test
    skilj.timestamp-test
    skilj.slow-commands-test
    skilj.integration-test
    skilj.graphql-test
    skilj.caller-reads-test
    skilj.graphql-limits-test
    skilj.federation-test
    skilj.agent-tools-test
    skilj.agent-test
    skilj.mcp-test
    skilj.blobs-test
    skilj.snapshots-test
    skilj.upcast-test
    skilj.encryption-test
    skilj.master-keys-test
    skilj.secrets-test
    skilj.vault-test
    skilj.s3-test
    skilj.doctor-test
    skilj.upgrade-test
    skilj.local-test
    skilj.deps-test])

(defn run [& _]
  (apply require test-namespaces)
  (let [{:keys [fail error]} (apply t/run-tests test-namespaces)]
    (shutdown-agents)
    (System/exit (if (zero? (+ fail error)) 0 1))))

(defn -main [& args] (apply run args))
