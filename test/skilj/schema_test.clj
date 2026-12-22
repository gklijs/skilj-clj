(ns skilj.schema-test
  (:require [clojure.test :refer [deftest is]]
            [skilj.json :as json]
            [skilj.schema :as schema]))

(defn- s [properties required]
  (json/write-str {"type" "object" "properties" properties "required" required}))

(def ^:private base (s {"id" {"type" "string"} "n" {"type" "integer"}} ["id"]))

(deftest compatible-changes
  (is (schema/backwards-compatible? base base))
  (is (schema/backwards-compatible? base (s {"id" {"type" "string"} "n" {"type" "integer"}
                                             "extra" {"type" "string"}} ["id"]))
      "an optional field added")
  (is (schema/backwards-compatible? base (s {"id" {"type" "string"} "n" {"type" "integer"}} []))
      "a required field loosened"))

(deftest incompatible-changes
  (is (= [{:field "n" :reason :removed}]
         (schema/incompatibilities base (s {"id" {"type" "string"}} ["id"]))))
  (is (= [{:field "n" :reason :type-changed}]
         (schema/incompatibilities base (s {"id" {"type" "string"} "n" {"type" "string"}} ["id"]))))
  (is (= [{:field "n" :reason :became-required}]
         (schema/incompatibilities base (s {"id" {"type" "string"} "n" {"type" "integer"}} ["id" "n"]))))
  (is (= [{:field "z" :reason :new-required-field}]
         (schema/incompatibilities base (s {"id" {"type" "string"} "n" {"type" "integer"}
                                            "z" {"type" "string"}} ["id" "z"]))))
  (is (= [{:field nil :reason :unreadable-schema}]
         (schema/incompatibilities base "{\"type\":\"object\"}")))
  (is (= [{:field "id" :reason :removed} {:field "n" :reason :type-changed}]
         (schema/incompatibilities base (s {"n" {"type" "number"}} [])))
      "the existing schema's fields, in key order"))
