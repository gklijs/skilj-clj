(ns skilj.schema-test
  (:require [clojure.test :refer [deftest is testing]]
            [skilj.commands :as commands]
            [skilj.json :as json]
            [skilj.schema :as schema])
  (:import (com.networknt.schema InputFormat JsonSchemaFactory)
           (com.sun.net.httpserver HttpHandler HttpServer)
           (java.io File FileOutputStream)
           (java.net InetAddress InetSocketAddress ServerSocket)
           (java.nio.charset StandardCharsets)
           (java.util UUID)
           (java.util.concurrent.atomic AtomicInteger)
           (java.util.jar JarEntry JarOutputStream)))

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

(defn- closed-local-port []
  (with-open [ss (ServerSocket. 0 1 (InetAddress/getByName "127.0.0.1"))]
    (.getLocalPort ss)))

(defn- start-schema-server [^AtomicInteger hits]
  (let [^bytes body (.getBytes "{\"type\":\"string\"}" StandardCharsets/UTF_8)
        server (HttpServer/create (InetSocketAddress. "127.0.0.1" 0) 0)]
    (.createContext server "/"
                    (reify HttpHandler
                      (handle [_ ex]
                        (.incrementAndGet hits)
                        (.add (.getResponseHeaders ex) "Content-Type" "application/json")
                        (.sendResponseHeaders ex 200 (alength body))
                        (with-open [os (.getResponseBody ex)]
                          (.write os body)))))
    (.setExecutor server nil)
    (.start server)
    server))

(defn- write-temp-schema-files []
  (let [json-file (File/createTempFile "skilj-ext-ref-" ".json")
        jar-file (File/createTempFile "skilj-ext-ref-" ".jar")
        body (.getBytes "{\"type\":\"string\"}" StandardCharsets/UTF_8)]
    (with-open [fos (FileOutputStream. json-file)]
      (.write fos body))
    (with-open [jos (JarOutputStream. (FileOutputStream. jar-file))]
      (.putNextEntry jos (JarEntry. "s.json"))
      (.write jos body)
      (.closeEntry jos))
    [json-file jar-file]))

(defn- assert-factory-blocks [label ^JsonSchemaFactory factory ^String schema-json]
  (let [ex (try
             (.validate (.getSchema factory schema-json) "{}" InputFormat/JSON)
             nil
             (catch Throwable t t))]
    (is (some? ex) (str label ": factory must throw instead of validating"))
    (when ex
      (is (= :external-schema-blocked (:skilj/error (ex-data ex)))
          (str label ": expected :external-schema-blocked, got " (class ex) ": " (.getMessage ex))))))

(defn- assert-errors-blocked [label ^String schema-json]
  (let [errs (try
               (schema/errors schema-json "{}")
               (catch Throwable t t))]
    (is (vector? errs) (str label ": schema/errors must return a vector, got " (pr-str errs)))
    (when (vector? errs)
      (is (seq errs) (str label ": schema/errors must be non-empty"))
      (is (re-find #"(?i)blocked|external" (str (first errs)))
          (str label ": expected blocked/external error message, got " (pr-str errs))))))

(def ^:private supported-meta-uris
  ["https://json-schema.org/draft/2020-12/schema"
   "https://json-schema.org/draft/2019-09/schema"
   "http://json-schema.org/draft-07/schema"
   "http://json-schema.org/draft-06/schema"
   "http://json-schema.org/draft-04/schema"])

(deftest blocks-external-refs-and-allows-local-and-data-ref-names
  (let [hits (AtomicInteger. 0)
        server (start-schema-server hits)
        [^File json-file ^File jar-file] (write-temp-schema-files)]
    (try
      (let [http-port (.getPort (.getAddress server))
            https-port (closed-local-port)
            base-url (str "http://127.0.0.1:" http-port "/")
            http-uri (str base-url "schema.json")
            https-uri (str "https://127.0.0.1:" https-port "/schema.json")
            file-uri (str (.toURI json-file))
            jar-uri (str "jar:" (.toURI jar-file) "!/s.json")
            classpath-uri "classpath:draft-07/schema"
            resource-uri "resource:draft-07/schema"
            http-schema (json/write-str {"$ref" http-uri})
            external-cases [["http" http-schema]
                            ["https" (json/write-str {"$ref" https-uri})]
                            ["file" (json/write-str {"$ref" file-uri})]
                            ["jar" (json/write-str {"$ref" jar-uri})]
                            ["classpath" (json/write-str {"$ref" classpath-uri})]
                            ["resource" (json/write-str {"$ref" resource-uri})]
                            ["relative" (json/write-str {"$ref" "other.json"})]
                            ["id+relative" (json/write-str {"$id" (str base-url "root.json") "$ref" "leaf.json"})]
                            ["dynamicRef" (json/write-str {"$dynamicRef" (str base-url "dyn.json")})]
                            ["meta-schema-in-ref" (json/write-str {"$ref" "https://json-schema.org/draft/2020-12/schema"})]]
            ^JsonSchemaFactory factory (var-get #'schema/factory)]
        (testing "payload factory throws :external-schema-blocked without connecting"
          (.set hits 0)
          (doseq [[label schema-json] external-cases]
            (assert-factory-blocks label factory schema-json))
          (is (= 0 (.get hits)) "local HTTP server must receive zero requests from factory"))

        (testing "schema/errors returns blocked message vector without throwing or connecting"
          (.set hits 0)
          (doseq [[label schema-json] external-cases]
            (assert-errors-blocked label schema-json))
          (is (= 0 (.get hits)) "local HTTP server must receive zero requests from schema/errors"))

        (testing "commands/validate! maps blocked external schema errors to :invalid-event-payload"
          (.set hits 0)
          (let [ex (try
                     (#'commands/validate! :invalid-event-payload "event" http-schema "{}")
                     nil
                     (catch clojure.lang.ExceptionInfo e e))]
            (is (some? ex))
            (is (= :invalid-event-payload (:skilj/error (ex-data ex))))
            (is (re-find #"(?i)blocked|external" (str (.getMessage ex))))
            (is (= 0 (.get hits)))))

        (testing "valid-schema? rejects non-'#' $ref, $dynamicRef, $recursiveRef, and unsupported $schema"
          (doseq [[label schema-val]
                  [["http" {"$ref" http-uri}]
                   ["https" {"$ref" https-uri}]
                   ["file" {"$ref" file-uri}]
                   ["jar" {"$ref" jar-uri}]
                   ["classpath" {"$ref" classpath-uri}]
                   ["resource" {"$ref" resource-uri}]
                   ["relative" {"$ref" "other.json"}]
                   ["empty" {"$ref" ""}]
                   ["non-string" {"$ref" 123}]
                   ["meta-schema-uri" {"$ref" "https://json-schema.org/draft/2020-12/schema"}]
                   ["allOf-nested" {"allOf" [{"$ref" http-uri}]}]
                   ["items-nested" {"type" "array" "items" {"$ref" http-uri}}]
                   ["additionalProperties-nested" {"type" "object" "additionalProperties" {"$ref" http-uri}}]
                   ["property-named-$ref-with-external-value" {"type" "object" "properties" {"$ref" {"$ref" http-uri}}}]
                   ["id+abs-self-ref" {"$id" (str base-url "self.json") "$ref" (str base-url "self.json")}]
                   ["dynamicRef-external" {"$dynamicRef" (str base-url "dyn.json")}]
                   ["recursiveRef-external" {"$recursiveRef" (str base-url "rec.json")}]
                   ["recursiveRef-2019-external" {"$schema" "https://json-schema.org/draft/2019-09/schema"
                                                  "$recursiveRef" (str base-url "rec.json")}]
                   ["unsupported-schema" {"$schema" "http://json-schema.org/draft-03/schema"}]]]
            (is (false? (schema/valid-schema? schema-val))
                (str label " must be rejected by valid-schema?"))))

        (testing "valid-schema? allows '$ref' as property, definition, dependency, or literal data"
          (doseq [[label schema-val]
                  [["properties" {"type" "object" "properties" {"$ref" {"type" "string"}}}]
                   ["patternProperties" {"type" "object" "patternProperties" {"$ref" {"type" "string"}}}]
                   ["dependentSchemas" {"type" "object" "dependentSchemas" {"$ref" {"type" "object"}}}]
                   ["definitions-key" {"type" "object" "definitions" {"$ref" {"type" "string"}} "$ref" "#/definitions/$ref"}]
                   ["$defs-key" {"type" "object" "$defs" {"$ref" {"type" "string"}} "$ref" "#/$defs/$ref"}]
                   ["dependencies-draft-07" {"$schema" "http://json-schema.org/draft-07/schema#"
                                             "type" "object"
                                             "dependencies" {"$ref" ["other"]}}]
                   ["dependentRequired-2020-12" {"type" "object"
                                                 "properties" {"$ref" {"type" "string"} "b" {}}
                                                 "dependentRequired" {"$ref" ["b"]}}]
                   ["dependentRequired-2019-09" {"$schema" "https://json-schema.org/draft/2019-09/schema"
                                                 "type" "object"
                                                 "properties" {"$ref" {"type" "string"} "b" {}}
                                                 "dependentRequired" {"$ref" ["b"]}}]
                   ["default" {"type" "object" "default" {"$ref" http-uri}}]
                   ["const" {"const" {"$ref" http-uri}}]
                   ["enum" {"enum" [{"$ref" http-uri}]}]
                   ["examples" {"type" "object" "examples" [{"$ref" http-uri}]}]
                   ["required" {"type" "object" "properties" {"$ref" {"type" "string"}} "required" ["$ref"]}]
                   ["property-named-$dynamicRef" {"type" "object" "properties" {"$dynamicRef" {"type" "string"}}}]
                   ["property-named-$recursiveRef" {"type" "object" "properties" {"$recursiveRef" {"type" "string"}}}]
                   ["recursive-local-$defs" {"$defs" {"T" {"type" "object"
                                                            "properties" {"children" {"type" "array"
                                                                                      "items" {"$ref" "#/$defs/T"}}}}}
                                             "$ref" "#/$defs/T"}]
                   ["local-dynamicRef" {"$dynamicAnchor" "node"
                                        "type" "object"
                                        "properties" {"next" {"$dynamicRef" "#node"}}}]
                   ["local-recursiveRef-2019" {"$schema" "https://json-schema.org/draft/2019-09/schema"
                                               "$recursiveAnchor" true
                                               "type" "object"
                                               "properties" {"next" {"$recursiveRef" "#"}}}]
                   ["boolean-true" true]]]
            (is (true? (schema/valid-schema? schema-val))
                (str label " must be allowed by valid-schema?"))))

        (testing "valid-schema? accepts all five supported meta-schema URIs with and without trailing '#'"
          (doseq [uri supported-meta-uris
                  variant [uri (str uri "#")]]
            (is (true? (schema/valid-schema? {"$schema" variant "type" "object"}))
                (str variant " must be supported"))))

        (testing "$id combined with local '#' and '$anchor' refs validates cleanly"
          (let [id-defs (json/write-str {"$id" "https://x.invalid/s"
                                         "$defs" {"T" {"type" "object"
                                                       "properties" {"a" {"type" "string"}}
                                                       "required" ["a"]}}
                                         "$ref" "#/$defs/T"})
                nested-id (json/write-str {"$id" "https://x.invalid/outer"
                                           "$defs" {"Inner" {"$id" "https://x.invalid/inner"
                                                             "$defs" {"Leaf" {"type" "object"
                                                                              "properties" {"a" {"type" "string"}}
                                                                              "required" ["a"]}}
                                                             "$ref" "#/$defs/Leaf"}}
                                           "$ref" "#/$defs/Inner"})
                id-anchor (json/write-str {"$id" "https://x.invalid/a"
                                           "$defs" {"Node" {"$anchor" "node"
                                                            "type" "object"
                                                            "properties" {"a" {"type" "string"}}
                                                            "required" ["a"]}}
                                           "$ref" "#node"})]
            (doseq [[label s-text] [["id+defs" id-defs] ["nested-id+defs" nested-id] ["id+anchor" id-anchor]]]
              (is (true? (schema/valid-schema? s-text)) label)
              (is (= [] (schema/errors s-text "{\"a\":\"ok\"}")) label)
              (is (seq (schema/errors s-text "{\"a\":1}")) label)))))
      (finally
        (.stop server 0)
        (.delete json-file)
        (.delete jar-file)))))

(defn- compiled-cache-map []
  (let [c (var-get #'schema/compiled)]
    (if (instance? clojure.lang.IDeref c)
      @c
      c)))

(deftest compiled-cache-bounded-and-valid-schema-bypasses-cache
  (let [prefix (str "cache-" (UUID/randomUUID) "-")
        make-schema (fn [label]
                      (json/write-str {"type" "object"
                                       "title" (str prefix label)
                                       "properties" {"v" {"type" "integer"}}}))]
    (testing "valid-schema? does not insert into compiled cache"
      (let [probe (make-schema "valid-only")
            size-before (.size ^java.util.Map (compiled-cache-map))]
        (is (true? (schema/valid-schema? probe)))
        (let [^java.util.Map after (compiled-cache-map)]
          (is (not (.containsKey after probe)))
          (is (= size-before (.size after))))))

    (testing "compiled cache caps at 256, evicts old entries, and protects hot entry"
      (let [t0 (make-schema "t0")
            t1 (make-schema "t1")
            hot (make-schema "hot")
            t299 (make-schema "t299")]
        ;; Insert t0, hot, and t1..t255 (257 distinct schemas) so regardless of
        ;; prior cache contents t0 is evicted and hot sits at the clock hand.
        (is (= [] (schema/errors t0 "{\"v\":1}")))
        (is (= [] (schema/errors hot "{\"v\":1}")))
        (doseq [i (range 1 256)]
          (is (= [] (schema/errors (make-schema (str "t" i)) "{\"v\":1}"))))
        ;; Touch hot so second-chance Clock marks it used before further churn.
        (is (= [] (schema/errors hot "{\"v\":1}")))
        (doseq [i (range 256 300)]
          (when (zero? (mod i 10))
            (is (= [] (schema/errors hot "{\"v\":1}"))))
          (is (= [] (schema/errors (make-schema (str "t" i)) "{\"v\":1}"))))
        (let [^java.util.Map after (compiled-cache-map)]
          (is (= 256 (.size after)))
          (is (.containsKey after hot) "hot entry must survive churn past 256")
          (is (not (.containsKey after t0)) "oldest schema t0 must be evicted")
          (is (not (.containsKey after t1)) "cold schema t1 must be evicted while hot is retained")
          (is (.containsKey after t299) "most recent schema t299 must be present"))))

    (testing "concurrent churn stays bounded at 256 without exceptions"
      (let [hot-set [(make-schema "conc-hot-0") (make-schema "conc-hot-1") (make-schema "conc-hot-2")]
            tasks (doall
                   (for [tid (range 8)]
                     (future
                       (doseq [i (range 300)]
                         (when (zero? (mod i 10))
                           (schema/errors (nth hot-set (mod i (count hot-set))) "{\"v\":1}"))
                         (schema/errors (make-schema (str "conc-" tid "-" i)) "{\"v\":1}"))
                       :ok)))]
        (is (= (repeat 8 :ok) (mapv deref tasks)))
        (is (<= (.size ^java.util.Map (compiled-cache-map)) 256))))))
