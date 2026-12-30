(ns skilj.deps-test
  "Checks dependency parity and minimum security versions across deps.edn,
  pom.xml, and the runtime classpath."
  (:require [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is]])
  (:import (javax.xml.parsers DocumentBuilderFactory)
           (org.postgresql.util DriverInfo)
           (org.w3c.dom Element NodeList)))

(defn- pom-dependency-version [path group-id artifact-id]
  (let [factory (DocumentBuilderFactory/newInstance)
        doc (.parse (.newDocumentBuilder factory) (io/file path))
        ^NodeList nodes (.getElementsByTagName doc "dependency")]
    (some (fn [i]
            (let [^Element el (.item nodes i)
                  child-text (fn [tag]
                               (let [^NodeList found (.getElementsByTagName el tag)]
                                 (when (pos? (.getLength found))
                                   (str/trim (.getTextContent (.item found 0))))))]
              (when (and (= group-id (child-text "groupId"))
                         (= artifact-id (child-text "artifactId")))
                (child-text "version"))))
          (range (.getLength nodes)))))

(defn- version-tuple [v]
  (when (string? v)
    (when-let [[_ major minor patch] (re-matches #"(\d+)\.(\d+)\.(\d+).*" v)]
      [(parse-long major) (parse-long minor) (parse-long patch)])))

(deftest pgjdbc-version-fixes-cve-2025-49146
  (let [deps (edn/read-string (slurp "deps.edn" :encoding "UTF-8"))
        edn-version (get-in deps [:deps 'org.postgresql/postgresql :mvn/version])
        pom-version (pom-dependency-version "pom.xml" "org.postgresql" "postgresql")
        runtime-version DriverInfo/DRIVER_VERSION
        parsed (version-tuple runtime-version)]
    (is (string? edn-version))
    (is (string? pom-version))
    (is (string? runtime-version))
    (is (= edn-version pom-version runtime-version)
        "deps.edn, pom.xml, and runtime pgjdbc versions must match")
    (is (some? parsed) (str "unexpected pgjdbc version format: " (pr-str runtime-version)))
    (is (not (neg? (compare parsed [42 7 7])))
        (str "pgjdbc must be >= 42.7.7 for CVE-2025-49146, got " runtime-version))))
