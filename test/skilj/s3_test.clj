(ns skilj.s3-test
  "The S3 blob store (docs/architecture.md §239): its signing against
  object_store's own vectors, then the contract skilj-blob-s3's `store.rs`
  checks - against S3Mock 4.11.0, which skilj tests on, and Versity Gateway
  v1.12.0, which checks signatures as S3 does - and an engine keeping its
  blobs there, against a real Postgres (SKILJ_TEST_DATABASE_URL). The
  containers are skipped, with a `skipping:` line, when Docker can't start
  one."
  (:require [clojure.java.shell :as sh]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [next.jdbc :as jdbc]
            [skilj.blobs :as blobs]
            [skilj.core :as skilj]
            [skilj.db :as db]
            [skilj.encryption :as enc]
            [skilj.ids :as ids]
            [skilj.s3 :as s3])
  (:import (java.io ByteArrayInputStream)
           (java.net URI)
           (java.net.http HttpClient HttpRequest HttpRequest$BodyPublishers HttpResponse HttpResponse$BodyHandlers)
           (java.time Instant)))

;; --- pure ---------------------------------------------------------------------------

(deftest requests-are-signed-as-object-store-signs-them
  (testing "object_store's test_sign_with_signed_payload"
    (is (= (str "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20220806/us-east-1/ec2/aws4_request, "
                "SignedHeaders=host;x-amz-content-sha256;x-amz-date, "
                "Signature=a3c787a7ed37f7fdfbfd2d7056a3d7c9d85e6d52a2bfbec73793c0be6e7862d4")
           (get (s3/sign {:method "GET" :uri (URI/create "https://ec2.amazon.com/") :payload-sha256 s3/empty-sha256}
                         {:region "us-east-1" :service "ec2" :now (Instant/parse "2022-08-06T18:01:34Z")
                          :credentials {:access-key-id "AKIAIOSFODNN7EXAMPLE"
                                        :secret-access-key "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}})
                "authorization"))))
  (testing "object_store's test_sign_port, with a query to canonicalise"
    (is (= (str "AWS4-HMAC-SHA256 Credential=H20ABqCkLZID4rLe/20220809/us-east-1/s3/aws4_request, "
                "SignedHeaders=host;x-amz-content-sha256;x-amz-date, "
                "Signature=9ebf2f92872066c99ac94e573b4e1b80f4dbb8a32b1e8e23178318746e7d1b4d")
           (get (s3/sign {:method "GET" :uri (URI/create "http://localhost:9000/tsm-schemas")
                          :query [["list-type" "2"] ["delimiter" "/"] ["prefix" ""] ["encoding-type" "url"]]
                          :payload-sha256 s3/empty-sha256}
                         {:region "us-east-1" :service "s3" :now (Instant/parse "2022-08-09T13:05:25Z")
                          :credentials {:access-key-id "H20ABqCkLZID4rLe"
                                        :secret-access-key "jMqRDgxSsBqqznfmddGdu1TmmZOJQxdM"}})
                "authorization"))))
  (testing "a session token is sent and signed"
    (let [h (s3/sign {:method "GET" :uri (URI/create "https://s3.us-east-1.amazonaws.com/b/k") :payload-sha256 s3/empty-sha256}
                     {:region "us-east-1" :service "s3" :now (Instant/now)
                      :credentials {:access-key-id "a" :secret-access-key "s" :session-token "t"}})]
      (is (= "t" (get h "x-amz-security-token")))
      (is (str/includes? (get h "authorization") "SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token")))))

(deftest object-keys-are-object-store-paths
  (is (= "tenant/bc/blob-1" (s3/object-key "tenant/bc/blob-1")))
  (is (= "tenant/bc/x" (s3/object-key "/tenant//bc/x/")) "empty parts dropped")
  (is (= "a b%25%7E./%2E%2E/%2E/%23%3F%2A%5C" (s3/object-key "a b%~./.././#?*\\")))
  (is (= "%C3%A9%0A" (s3/object-key "\u00e9\n")) "non-ASCII and controls encoded")
  (is (= "a%20b/%25~." (s3/uri-encode "a b/%~." true)) "the URL's path encodes the key again, as object_store does")
  (is (= "a%2Fb" (s3/uri-encode "a/b"))))

(defn- error-of [f]
  (try (f) nil (catch clojure.lang.ExceptionInfo e (ex-message e))))

(deftest a-store-is-configured-as-object-store-configures-one
  (let [creds {:access-key-id "a" :secret-access-key "s"}]
    (is (= "https://s3.us-east-1.amazonaws.com/b" (:bucket-endpoint (s3/s3-blob-store (assoc creds :bucket "b")))))
    (is (= "https://b.s3.eu-west-1.amazonaws.com"
           (:bucket-endpoint (s3/s3-blob-store (assoc creds :bucket "b" :region "eu-west-1" :virtual-hosted-style? true)))))
    (is (= "http://localhost:9000/b"
           (:bucket-endpoint (s3/s3-blob-store (assoc creds :bucket "b" :endpoint "http://localhost:9000/" :allow-http? true)))))
    (is (= "https://b.example" (:bucket-endpoint (s3/s3-blob-store (assoc creds :bucket "b" :endpoint "https://b.example"
                                                                         :virtual-hosted-style? true)))))
    (is (= "tenant" (:prefix (s3/s3-blob-store (assoc creds :bucket "b" :prefix "/tenant/")))))
    (is (= "the S3 endpoint http://localhost:9000/b is plain HTTP, which needs :allow-http? (AWS_ALLOW_HTTP)"
           (error-of #(s3/s3-blob-store (assoc creds :bucket "b" :endpoint "http://localhost:9000")))))
    (is (str/starts-with? (error-of #(s3/s3-blob-store {:bucket "b"})) "an S3 blob store needs credentials"))
    (is (some? (s3/s3-blob-store {:bucket "b" :credentials (constantly creds)})))
    (testing "the AWS_* variables, by object_store's names"
      (let [env-config #'s3/env-config]
        (is (= {:region "eu-west-1" :endpoint "http://s3e" :virtual-hosted-style? nil :allow-http? true
                :access-key-id "a" :secret-access-key "s" :session-token "t"}
               (env-config {"AWS_DEFAULT_REGION" "eu-west-1" "AWS_ENDPOINT_URL" "http://e" "AWS_ENDPOINT_URL_S3" "http://s3e"
                            "AWS_ALLOW_HTTP" "Yes" "AWS_ACCESS_KEY_ID" "a" "AWS_SECRET_ACCESS_KEY" "s" "AWS_TOKEN" "t"})))
        (is (= "eu-north-1" (:region (env-config {"AWS_DEFAULT_REGION" "eu-west-1" "AWS_REGION" "eu-north-1"}))))
        (is (= "AWS_ALLOW_HTTP: failed to parse \"maybe\" as boolean" (error-of #(env-config {"AWS_ALLOW_HTTP" "maybe"}))))))))

;; --- the servers ----------------------------------------------------------------------

(def ^:private access-key "skiljtest")
(def ^:private secret-key "skiljtestsecret")
(def ^:private bucket "skilj-test")

(defn- bucket-request
  "A signed request to the bucket itself: `[status body]`."
  [endpoint method query]
  (let [uri (URI/create (str endpoint "/" bucket))
        headers (s3/sign {:method method :uri uri :query query :payload-sha256 s3/empty-sha256}
                         {:region "us-east-1" :service "s3" :now (Instant/now)
                          :credentials {:access-key-id access-key :secret-access-key secret-key}})
        full (if (seq query) (URI/create (str uri "?" (s3/canonical-query query))) uri)
        ^HttpResponse r (.send (HttpClient/newHttpClient)
                               (.build ^java.net.http.HttpRequest$Builder (reduce (fn [^java.net.http.HttpRequest$Builder b [k v]] (.header b k v))
                                               (.method (HttpRequest/newBuilder full) method (HttpRequest$BodyPublishers/noBody))
                                               headers))
                               (HttpResponse$BodyHandlers/ofString))]
    [(.statusCode r) (.body r)]))

(defn- answers? [endpoint]
  (try (= 200 (first (bucket-request endpoint "GET" [["list-type" "2"]]))) (catch Exception _ false)))

(defn- start-server
  "`{:label :endpoint :container :checks-signatures?}` for an S3-compatible
  server with the bucket, or nil when Docker can't start it."
  [label port args {:keys [create-bucket? checks-signatures?]}]
  (let [{:keys [exit out err]} (try (apply sh/sh "docker" "run" "-d" "--rm" "-p" (str "127.0.0.1::" port) args)
                                    (catch java.io.IOException e {:exit -1 :err (.getMessage e)}))]
    (if-not (zero? exit)
      (do (println "skipping: starting the" label "container failed (is Docker running?):" (str/trim (str err))) nil)
      (let [container (str/trim out)
            endpoint (str "http://" (first (str/split-lines (:out (sh/sh "docker" "port" container (str port))))))
            up? (fn [] (if create-bucket?
                         (or (try (#{200 409} (first (bucket-request endpoint "PUT" nil))) (catch Exception _ nil))
                             false)
                         (answers? endpoint)))]
        (if-not (some (fn [_] (or (up?) (do (Thread/sleep 250) false))) (range 480))
          (do (sh/sh "docker" "stop" container)
              (println "skipping: the" label "container never answered") nil)
          {:label label :endpoint endpoint :container container :checks-signatures? checks-signatures?})))))

(def ^:dynamic *servers* nil)

(defn- with-servers [f]
  (let [servers (vec (keep identity
                           [(start-server "S3Mock" 9090
                                          ["-e" (str "COM_ADOBE_TESTING_S3MOCK_STORE_INITIAL_BUCKETS=" bucket)
                                           "adobe/s3mock:4.11.0"]
                                          {})
                            (start-server "Versity Gateway" 7070
                                          ["-e" (str "ROOT_ACCESS_KEY=" access-key) "-e" (str "ROOT_SECRET_KEY=" secret-key)
                                           "versity/versitygw:v1.12.0" "posix" "/tmp"]
                                          {:create-bucket? true :checks-signatures? true})]))]
    (try (binding [*servers* servers] (f))
         (finally (doseq [{:keys [container]} servers] (sh/sh "docker" "stop" container))))))

(use-fixtures :once with-servers)

(defn- store-on [{:keys [endpoint]} prefix & {:as config}]
  (s3/s3-blob-store (merge {:bucket bucket :prefix prefix :endpoint endpoint :allow-http? true
                            :access-key-id access-key :secret-access-key secret-key}
                           config)))

(defn- listed
  "What the bucket holds under `prefix`: `{:objects [..] :uploads n}`, the
  multipart uploads begun and neither completed nor aborted."
  [{:keys [endpoint]} prefix]
  (let [[_ objects] (bucket-request endpoint "GET" [["list-type" "2"] ["prefix" prefix]])
        [_ uploads] (bucket-request endpoint "GET" [["uploads" ""] ["prefix" prefix]])]
    {:objects (mapv second (re-seq #"<Key>([^<]*)</Key>" objects))
     :uploads (count (re-seq #"<UploadId>" uploads))}))

(defn- ex-error [f]
  (try (f) nil (catch clojure.lang.ExceptionInfo e (ex-data e))))

(defn- exercise [{:keys [label checks-signatures?] :as server}]
  (testing label
    (let [prefix (str "t" (subs (ids/token-id) 0 8))
          store (store-on server (str "/" prefix "/"))
          ;; Past the 10 MiB part size, so a multipart upload happens.
          data (byte-array (* 11 1024 1024) (byte 3))
          stored (blobs/put-bytes! store "bc" "blob-1" (ByteArrayInputStream. data) (alength data))]
      (is (= (str prefix "/bc/blob-1") (:storage-key stored)))
      (is (= (alength data) (:size stored)))
      (is (java.util.Arrays/equals data (.readAllBytes ^java.io.InputStream (blobs/open-bytes store "bc" (:storage-key stored)))))
      (testing "a small blob is one PUT, and an empty one is stored too"
        (doseq [[id ^bytes b] [["small" (.getBytes "hello")] ["empty" (byte-array 0)]
                               ["exact" (byte-array s3/part-bytes (byte 9))]]]
          (let [{:keys [storage-key size]} (blobs/put-bytes! store "bc" id (ByteArrayInputStream. b) (alength b))]
            (is (= (alength b) size))
            (is (java.util.Arrays/equals b (.readAllBytes ^java.io.InputStream (blobs/open-bytes store "bc" storage-key))))
            (blobs/delete-bytes! store "bc" storage-key))))
      (blobs/delete-bytes! store "bc" (:storage-key stored))
      (is (= :blob-store-error (:skilj/error (ex-error #(blobs/open-bytes store "bc" (:storage-key stored))))))
      (testing "something already gone is not an error"
        (is (nil? (blobs/delete-bytes! store "bc" (:storage-key stored)))))
      (testing "too large: refused, and nothing is left behind"
        (is (= {:skilj/error :blob-too-large :limit 16}
               (ex-error #(blobs/put-bytes! store "bc" "blob-2" (ByteArrayInputStream. (byte-array 64)) 16))))
        (is (= :blob-too-large (:skilj/error (ex-error #(blobs/put-bytes! store "bc" "blob-3" (ByteArrayInputStream. data)
                                                                              (- (alength data) 1))))))
        (is (= {:objects [] :uploads 0} (listed server prefix)) "the multipart upload past its first part was aborted"))
      (when checks-signatures?
        (testing "a wrong secret is refused by the server"
          (let [wrong (store-on server prefix :credentials (constantly {:access-key-id access-key :secret-access-key "wrong"}))]
            (is (str/includes? (get (ex-error #(blobs/put-bytes! wrong "bc" "x" (ByteArrayInputStream. (byte-array 1)) 1)) "0")
                               "403 SignatureDoesNotMatch"))))))))

(deftest the-contract-holds-against-s3-compatible-servers
  (if (empty? *servers*)
    (println "skipping: no S3-compatible container")
    (doseq [server *servers*] (exercise server))))

;; --- an engine keeping its blobs there --------------------------------------------------------

(def ^:private admin-url (System/getenv "SKILJ_TEST_DATABASE_URL"))

(defn- with-db [f]
  (let [name (str "skilj_clj_" (subs (ids/token-id) 0 12))
        {:keys [jdbc-url username password] :as spec} (db/parse-url admin-url)
        admin (jdbc/get-datasource {:jdbcUrl jdbc-url :user username :password password})
        [base query] (str/split jdbc-url #"\?" 2)]
    (jdbc/execute! admin [(str "CREATE DATABASE " name)])
    (try (f (assoc spec :jdbc-url (str (subs base 0 (inc (str/last-index-of base "/"))) name
                                       (when query (str "?" query)))))
         (finally (jdbc/execute! admin [(str "DROP DATABASE " name " WITH (FORCE)")])))))

(def ^:private filed-schema
  {"type" "object"
   "properties" {"id" {"type" "string"} "customer" {"type" "string"}
                 "contract" {"$ref" "#/definitions/BlobRef"} "scan" {"$ref" "#/definitions/BlobRef"}}
   "definitions" {"BlobRef" {"type" "object" "required" ["$blob" "sha256" "size" "media_type"]
                             "properties" {"$blob" {"type" "string"} "sha256" {"type" "string"}
                                           "size" {"type" "integer"} "media_type" {"type" "string"}}}}})

(def ^:private docs
  (let [fields [{:field "contract"} {:field "scan" :subject-key "customer" :subject-field "customer"}]]
    {:event-types [{:name "Filed" :schema filed-schema :tag-mappings [{:key "id" :field "id"}] :blob-fields fields}]
     :command-types [{:name "File" :schema filed-schema :tag-mappings [{:key "id" :field "id"}] :blob-fields fields
                      :consistency-query [(skilj/nothing)]
                      :decide (fn [payload _ _] (skilj/accept (skilj/event "Filed" payload)))}]}))

(defn- read-bytes [app id]
  (when-let [{:keys [stream]} (skilj/read-blob app "docs" id)]
    (with-open [^java.io.InputStream s stream] (.readAllBytes s))))

(deftest an-engine-keeps-its-blobs-in-the-bucket
  (let [server (last *servers*)]
    (cond
      (nil? server) (println "skipping: no S3-compatible container")
      (nil? admin-url) (println "SKILJ_TEST_DATABASE_URL not set; skipping database tests")
      :else
      (with-db
        (fn [url]
          (let [prefix (str "e" (subs (ids/token-id) 0 8))
                app (skilj/start! {:database-url url :contexts {"docs" docs} :background? false
                                   :key-provider (enc/in-memory-provider)
                                   :blob-store (store-on server prefix)
                                   :max-blob-bytes (* 32 1024 1024)})
                q (fn [sql & params] (db/query (:ds app) (into [sql] params)))]
            (try
              (let [big (byte-array (map unchecked-byte (range (* 12 1024 1024))))
                    plain (skilj/upload-blob! app "docs" "application/octet-stream" big)
                    sealed (skilj/upload-blob! app "docs" "text/plain" "for c1 only" {:subject-key "customer" :subject-value "c1"})
                    orphan (skilj/upload-blob! app "docs" "text/plain" "nobody")]
                (is (java.util.Arrays/equals big ^bytes (read-bytes app (get plain "$blob"))) "past the Postgres store's limit")
                (is (= "for c1 only" (String. ^bytes (read-bytes app (get sealed "$blob")))))
                (is (= (set (map #(str prefix "/docs/" (get % "$blob")) [plain sealed orphan]))
                       (set (:objects (listed server prefix)))))
                (is (empty? (q "SELECT 1 FROM bc_docs.blob_bytes")) "nothing in Postgres")
                (is (= :accepted (:outcome (skilj/submit! app "docs" "File" {:id "d1" :customer "c1"
                                                                               :contract plain :scan sealed}))))
                (testing "forgetting the subject, then collecting, removes its object; an orphan past its grace goes too"
                  (skilj/forget-subject! app "docs" "customer" "c1")
                  (is (nil? (read-bytes app (get sealed "$blob"))))
                  (q "UPDATE bc_docs.blobs SET grace_from = now() - interval '2 days' WHERE id = ? RETURNING id"
                     (get orphan "$blob"))
                  (skilj/collect-blobs! app)
                  (is (= [(str prefix "/docs/" (get plain "$blob"))] (:objects (listed server prefix))))))
              (finally (skilj/stop! app)))))))))
