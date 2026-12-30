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

(defn- nested-arrays [n]
  (str (apply str (repeat n "[")) (apply str (repeat n "]"))))

(defn- nested-objects [n]
  (str (apply str (repeat n "{\"a\":")) "0" (apply str (repeat n "}"))))

(defn- parse-outcome [s]
  (try
    {:ok (:value (body/parse s))}
    (catch clojure.lang.ExceptionInfo e
      (if-let [{:keys [message line col]} (::body/syntax-at (ex-data e))]
        {:error (str message " at line " line " column " col)}
        {:exception (class e) :message (.getMessage e)}))
    (catch StackOverflowError _
      {:error :stack-overflow})))

(defn- read-json-outcome [s]
  (try
    {:ok (body/read-json s)}
    (catch clojure.lang.ExceptionInfo e
      {:error (::body/syntax (ex-data e))})
    (catch StackOverflowError _
      {:error :stack-overflow})))

(defn- decode-outcome [s shape]
  (try
    {:ok (body/decode s shape)}
    (catch clojure.lang.ExceptionInfo e
      (let [{::body/keys [syntax shape]} (ex-data e)]
        {:error (or syntax shape)}))
    (catch StackOverflowError _
      {:error :stack-overflow})))

(deftest enforces-serde-json-recursion-limit
  ;; Matches serde_json 1.0.157 container depth boundary: 127 succeeds, 128 fails.
  (is (contains? (parse-outcome (nested-arrays 127)) :ok))
  (is (= {:error "recursion limit exceeded at line 1 column 128"}
         (parse-outcome (nested-arrays 128))))
  (is (= {:error "recursion limit exceeded at line 1 column 128"}
         (parse-outcome (nested-arrays 129))))
  (is (= {:error "recursion limit exceeded at line 1 column 128"}
         (parse-outcome (apply str (repeat 128 "[")))))
  (is (contains? (parse-outcome (nested-objects 127)) :ok))
  (is (= {:error "recursion limit exceeded at line 1 column 636"}
         (parse-outcome (nested-objects 128))))
  (is (contains? (parse-outcome (str "[" (nested-arrays 126) "," (nested-arrays 126) "]")) :ok))
  (is (= {:error "recursion limit exceeded at line 1 column 128"}
         (parse-outcome (str "[" (nested-arrays 127) "," (nested-arrays 127) "]"))))
  (is (contains? (parse-outcome (str (apply str (repeat 126 "[")) "{}" (apply str (repeat 126 "]")))) :ok))
  (is (= {:error "recursion limit exceeded at line 1 column 128"}
         (parse-outcome (str (apply str (repeat 127 "[")) "{}" (apply str (repeat 127 "]"))))))
  (is (= {:error "recursion limit exceeded at line 2 column 1"}
         (parse-outcome (str (apply str (repeat 127 "[")) "\n[" (apply str (repeat 128 "]"))))))
  (is (= {:error "recursion limit exceeded at line 2 column 1"}
         (parse-outcome (str (apply str (repeat 127 "{\"a\":")) "\n{}" (apply str (repeat 127 "}"))))))
  (is (= {:error "recursion limit exceeded at line 1 column 131"}
         (parse-outcome (str (apply str (repeat 127 "[")) "   [" (apply str (repeat 128 "]"))))))
  (is (= {:error "recursion limit exceeded at line 1 column 128"}
         (parse-outcome (nested-arrays 50000))))
  (is (contains? (read-json-outcome (nested-arrays 127)) :ok))
  (is (= {:error "recursion limit exceeded at line 1 column 128"}
         (read-json-outcome (nested-arrays 128))))
  (is (= {:error "recursion limit exceeded at line 1 column 128"}
         (read-json-outcome (nested-arrays 50000))))
  (is (contains? (decode-outcome (str "{\"payload\":" (nested-arrays 126) "}") trigger) :ok))
  (is (= {:error (str "payload" (apply str (repeat 126 "[0]")) ": recursion limit exceeded at line 1 column 138")}
         (decode-outcome (str "{\"payload\":" (nested-arrays 127) "}") trigger)))
  (is (= {:error (str (apply str (repeat 127 "[0]")) ": recursion limit exceeded at line 1 column 128")}
         (decode-outcome (nested-arrays 50000) trigger))))
