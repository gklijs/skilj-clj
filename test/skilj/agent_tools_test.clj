(ns skilj.agent-tools-test
  "The agent tools' definitions and the endpoint's configuration checks,
  after skilj's own unit tests (skilj-core's agent_tools, skilj's agent)."
  (:require [clojure.test :refer [deftest is testing]]
            [skilj.agent :as agent]
            [skilj.agent-tools :as tools]
            [skilj.core :as skilj]))

(deftest tool-names
  (is (tools/valid-tool-name? "banking-DepositMoney"))
  (is (tools/valid-tool-name? (apply str (repeat 64 "a"))))
  (doseq [bad ["" (apply str (repeat 65 "a")) "bank.ing-Deposit" "bank ing-Deposit" "bänking-Deposit" "a-b\n"]]
    (is (not (tools/valid-tool-name? bad)) bad))
  (is (= ["t3nant_x" "Do-It"] (tools/split-tool-name "t3nant_x-Do-It")))
  (doseq [bad ["nodash" "-x" "x-" "-" ""]] (is (nil? (tools/split-tool-name bad)) bad)))

(defn- problem [schema]
  (try (tools/portable-schema schema) nil
       (catch clojure.lang.ExceptionInfo e (::tools/schema-problem (ex-data e)))))

(deftest portable-schemas
  (is (= {"properties" {"a" {"type" "string" "description" "an a"}
                        "l" {"type" "array" "items" {"properties" {"x" {"type" "string" "description" "sibling"}}}}}}
         (tools/portable-schema
          {"$schema" "http://json-schema.org/draft-07/schema#"
           "definitions" {"A" {"type" "string" "description" "the definition's"}}
           "$defs" {"B/c" {"properties" {"x" {"$ref" "#/definitions/A" "description" "sibling"}}}}
           "properties" {"a" {"$ref" "#/definitions/A" "description" "an a"}
                         "l" {"type" "array" "items" {"$ref" "#/$defs/B~1c"}}}})))
  (testing "names of fields and data are never keywords"
    (let [schema {"type" "object"
                  "properties" {"$ref" {"type" "string"} "$schema" {"type" "string"} "definitions" {"type" "string"}
                                "x" {"default" {"$ref" 1 "$schema" "kept"}}}}]
      (is (= schema (tools/portable-schema schema)))))
  (is (= "the payload type refers to itself" (problem {"properties" {"c" {"items" {"$ref" "#"}}}})))
  (is (= "the definition \"N\" refers to itself"
         (problem {"$defs" {"N" {"properties" {"next" {"$ref" "#/$defs/N"}}}} "properties" {"n" {"$ref" "#/$defs/N"}}})))
  (is (= "the $ref \"#/$defs/Gone\" can't be resolved" (problem {"$ref" "#/$defs/Gone"})))
  (is (= "the $ref \"https://example.test/x\" can't be resolved" (problem {"$ref" "https://example.test/x"}))))

(deftest definitions
  (let [definition (fn [command]
                     (first (skilj/agent-tool-definitions
                             {"shop" {:command-types [(merge {:name "Buy" :schema {"type" "object"} :agent-callable true}
                                                             command)]}})))
        refused (fn [command] (try (definition command) nil
                                   (catch clojure.lang.ExceptionInfo e (:skilj/error (ex-data e)))))]
    (is (nil? (definition {:agent-callable false})))
    (is (= "Submits the Buy command of shop." (get (definition {}) "description")))
    (is (= "Buys it." (get (definition {:schema {"type" "object" "description" "Buys it."}}) "description")))
    (is (= "Buys.\n\nRejection kinds: sold_out, too_late."
           (get (definition {:description "Buys." :rejection-kinds ["sold_out" "too_late"]
                             :schema {"type" "object" "description" "Not this."}}) "description")))
    (let [{:strs [name inputSchema]} (definition {:schema "{\"$schema\":\"x\",\"type\":\"object\"}"})]
      (is (= "shop-Buy" name))
      (is (= {"type" "object"} (get-in inputSchema ["properties" "payload"])))
      (is (= ["payload"] (get inputSchema "required")))
      (is (false? (get inputSchema "additionalProperties"))))
    (is (= :agent-tool-refused (refused {:name (apply str (repeat 60 "B"))})))
    (is (= :agent-tool-refused (refused {:schema {"properties" {"c" {"$ref" "#"}}}})))
    (is (nil? (refused {:agent-callable false :schema {"properties" {"c" {"$ref" "#"}}}})))))

(deftest endpoint-options
  (is (nil? (agent/options nil nil)))
  (is (nil? (agent/options false nil)))
  (is (= {:url nil} (agent/options true nil)))
  (let [refused (fn [url idp] (try (agent/options {:url url} idp) nil
                                   (catch clojure.lang.ExceptionInfo e (:skilj/error (ex-data e)))))]
    (doseq [ok ["https://api.example.com/v1/mcp" "https://x.example/api/v1/mcp" "http://localhost:8080/v1/mcp"
                "http://127.0.0.1/v1/mcp" "http://[::1]:3000/v1/mcp"]]
      (is (= {:url ok} (agent/options {:url ok} {})) ok))
    (is (= :agent-endpoint-needs-identity-provider (refused "https://x.example/v1/mcp" nil)))
    (doseq [bad ["" "/v1/mcp" "https://x.example/v1/mcp?a=1" "https://x.example/v1/mcp?" "https://x.example/v1/mcp#f"
                 "https://user:pw@x.example/v1/mcp" "https://user@x.example/v1/mcp" "http://x.example/v1/mcp"
                 "ftp://x.example/v1/mcp" "https://x.example/mcp" "https://x.example/v1/mcp/" "HTTPS://X.EXAMPLE/v1/mcp"
                 "https://x.example/a/../v1/mcp" "https://x.example/\"q/v1/mcp" "https://x.example/a b/v1/mcp"
                 "https://x.example:443/v1/mcp" "https://x.example/a/%2e%2E/v1/mcp" "https://x.example\\v1/mcp"
                 "https:///v1/mcp" "https://x.example/v1/mcp\n" 5]]
      (is (= :agent-endpoint-url-invalid (refused bad {})) (pr-str bad)))
    (is (= :invalid-config (try (agent/options {:uri "https://x.example/v1/mcp"} {})
                                (catch clojure.lang.ExceptionInfo e (:skilj/error (ex-data e))))))))
