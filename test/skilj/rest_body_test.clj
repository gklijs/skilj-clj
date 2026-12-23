(ns skilj.rest-body-test
  "The messages serde gives for malformed bodies, as recorded from skilj-rest
  by scripts/rest-conformance.sh."
  (:require [clojure.test :refer [deftest is]]
            [skilj.rest.body :as body]))

(def ^:private trigger
  {:name "CommandTriggerRequest" :fields [["payload" :any true] ["correlationId" :string false]
                                          ["causationId" :string false]]})

(defn- message [s]
  (try (body/decode s trigger) nil
       (catch clojure.lang.ExceptionInfo e
         (let [{::body/keys [syntax shape]} (ex-data e)] (or syntax shape)))))

(deftest malformed-bodies-get-serdes-messages
  (is (= "key must be a string at line 1 column 2" (message "{not json")))
  (is (= "EOF while parsing a value at line 1 column 0" (message "")))
  (is (= "trailing comma at line 1 column 14" (message "{\"payload\":1,}")))
  (is (= "trailing characters at line 1 column 15" (message "{\"payload\":1} x")))
  (is (= "payload: expected ident at line 1 column 15" (message "{\"payload\":nul}")))
  (is (= "payload: invalid number at line 1 column 13" (message "{\"payload\":01}")))
  (is (= "payload.?: EOF while parsing an object at line 1 column 17" (message "{\"payload\":{\"a\":1")))
  (is (= "missing field `payload` at line 3 column 1" (message "{\n  \"correlationId\": \"x\"\n}\n")))
  (is (= "correlationId: invalid type: integer `7`, expected a string at line 1 column 30"
         (message "{\"payload\":1,\"correlationId\":7}")))
  (is (= "causationId: invalid type: sequence, expected a string at line 1 column 15"
         (message "{\"causationId\":[1],\"x\":1}")))
  (is (= "invalid length 0, expected struct CommandTriggerRequest with 3 elements at line 1 column 2"
         (message "[]")))
  (is (= "trailing characters at line 1 column 17" (message "[1, null, null, 4]")))
  (is (= {"payload" 1} (body/decode "{\"payload\":1}" trigger))))
