(ns wallet.mcp
  "The wallet's read-only MCP server for debugging (see skilj.mcp): what an
  agent asks to find out why a command was rejected. It serves DATABASE_URL,
  or SKILJ_DATABASE_URL as the example does, or with `--local` local mode's
  running server, and writes nothing.

    claude mcp add wallet -- clojure -M:example-mcp"
  (:require [skilj.mcp :as mcp]
            [wallet.core :as wallet]))

(defn -main [& args]
  (System/exit (mcp/run args {:database-url (System/getenv "SKILJ_DATABASE_URL")
                              :contexts {wallet/context-name wallet/context}})))
