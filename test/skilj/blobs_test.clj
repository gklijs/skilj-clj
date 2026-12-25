(ns skilj.blobs-test
  "Blobs (docs/architecture.md §239): the pure parts, and against a real
  Postgres (SKILJ_TEST_DATABASE_URL, as skilj.integration-test) uploading,
  referencing, reading, erasing and collecting them, in process and over
  REST."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [next.jdbc :as jdbc]
            [skilj.access :as access]
            [skilj.blobs :as blobs]
            [skilj.core :as skilj]
            [skilj.db :as db]
            [skilj.encryption :as enc]
            [skilj.ids :as ids]
            [skilj.json :as json])
  (:import (java.security MessageDigest)))

;; --- pure -------------------------------------------------------------------------

(defn- reference [id] {"$blob" id "sha256" "ab" "size" 2 "media_type" "text/plain"})

(deftest references-are-found-by-field-with-list-indices-left-out
  (is (= [["attachments" "b"] ["attachments" "c"] ["contract" "a"] ["nested.scan" "d"]]
         (sort (map (juxt :field #(get-in % [:reference "$blob"]))
                    (blobs/find-refs {"contract" (reference "a")
                                      "attachments" [(reference "b") (reference "c")]
                                      "nested" {"scan" (reference "d")}
                                      "other" 1}))))))

(deftest an-undeclared-or-malformed-reference-is-refused
  (let [payload (json/write-str {"contract" (reference "a")})
        refused (fn [fields text] (try (blobs/claims fields text) nil
                                       (catch clojure.lang.ExceptionInfo e (ex-message e))))]
    (is (= 1 (count (blobs/claims [{:field "contract"}] payload))))
    (is (= "the blob reference in \"contract\" is refused: this field is not declared as a blob field"
           (refused [{:field "other"}] payload)))
    (testing "a key spelled with an escape is found"
      (is (some? (refused [{:field "other"}]
                          "{\"contract\":{\"\\u0024blob\":\"a\",\"sha256\":\"ab\",\"size\":2,\"media_type\":\"t\"}}"))))
    (is (= "the blob reference in \"contract\" is refused: not a blob reference: missing field `sha256`"
           (refused [{:field "contract"}] (json/write-str {"contract" {"$blob" "a"}}))))
    (is (= "the blob reference in \"contract\" is refused: not a blob reference: invalid value: integer `-1`, expected u64"
           (refused [{:field "contract"}] (json/write-str {"contract" (assoc (reference "a") "size" -1)}))))
    (is (= "the blob reference in \"scan\" is refused: the payload names no subject in \"customer\""
           (refused [{:field "scan" :subject-key "customer" :subject-field "customer"}]
                    (json/write-str {"scan" (reference "a")}))))
    (testing "what a parked delivery pins: only the valid declared ones"
      (is (= [["plain" "p1" nil]]
             (map (juxt :field #(get-in % [:reference "$blob"]) :subject)
                  (blobs/valid-claims [{:field "plain"} {:field "owned" :subject-key "customer" :subject-field "customer_id"}]
                                      {"plain" (reference "p1") "owned" (reference "o1") "undeclared" (reference "u1")
                                       "malformed" {"$blob" "m1"}})))))))

(deftest validation-refuses-what-a-type-cannot-mean
  (let [schema (json/write-str {"type" "object"
                                "properties" {"id" {"type" "string"}
                                              "doc" {"$ref" "#/$defs/Ref"}
                                              "maybe" {"anyOf" [{"$ref" "#/$defs/Ref"} {"type" "null"}]}
                                              "list" {"type" "array" "items" {"$ref" "#/$defs/Ref"}}
                                              "nested" {"type" "object" "properties" {"doc" {"$ref" "#/$defs/Ref"}}}}
                                "$defs" {"Ref" {"type" "object" "properties" {"$blob" {"type" "string"}}}}})
        ok? (fn [fields & [sensitive]] (empty? (blobs/problems schema fields sensitive)))]
    (is (ok? [{:field "doc"} {:field "maybe"} {:field "list"}
              {:field "nested.doc" :subject-key "customer" :subject-field "id"}]))
    (is (not (ok? [{:field ""}])))
    (is (not (ok? [{:field "missing"}])))
    (is (not (ok? [{:field "doc"} {:field "doc"}])))
    (is (not (ok? [{:field "doc" :subject-key "customer" :subject-field "missing"}])))
    (is (not (ok? [{:field "doc" :subject-key "customer"}])))
    (is (not (ok? [{:field "doc" :subject-key "secret" :subject-field "id"}])))
    (doseq [[sensitive field] [["doc" "doc"] ["nested" "nested.doc"] ["nested.doc" "nested.doc"]]]
      (is (not (ok? [{:field field}] [{:field sensitive :subject-key "customer" :subject-field "id"}]))))
    (is (ok? [{:field "doc"}] [{:field "document" :subject-key "c" :subject-field "id"}])
        "a prefix of the name alone isn't nesting")
    (testing "a subject can be added but not changed or dropped"
      (let [plain {:field "doc"} customer {:field "doc" :subject-key "customer" :subject-field "id"}
            other {:field "doc" :subject-key "supplier" :subject-field "id"}]
        (is (blobs/subjects-unchanged? [plain] [customer]))
        (is (not (blobs/subjects-unchanged? [customer] [plain])))
        (is (not (blobs/subjects-unchanged? [customer] [other])))
        (is (blobs/subjects-unchanged? [customer] [customer]))))))

(deftest frames-round-trip-and-refuse-tampering
  (let [k (enc/random-bytes 32)
        sizes [0 1 65535 65536 65537 200000]]
    (doseq [n sizes]
      (let [data (byte-array (map unchecked-byte (range n)))
            sealed (#'blobs/encrypting-stream (java.io.ByteArrayInputStream. data) k "id")
            stored (.readAllBytes ^java.io.InputStream sealed)]
        (is (= (blobs/stored-size n) (alength stored)))
        (is (= n (blobs/plaintext-size (alength stored))))
        (is (java.util.Arrays/equals data (.readAllBytes ^java.io.InputStream
                                                         (#'blobs/decrypting-stream (java.io.ByteArrayInputStream. stored)
                                                                                    k "id" (alength stored)))))
        (testing "another blob's id doesn't open it"
          (is (thrown? java.io.IOException
                       (.readAllBytes ^java.io.InputStream
                                      (#'blobs/decrypting-stream (java.io.ByteArrayInputStream. stored) k "other"
                                                                 (alength stored))))))))))

;; --- against Postgres --------------------------------------------------------------

(def ^:private admin-url (System/getenv "SKILJ_TEST_DATABASE_URL"))
(def ^:dynamic *url* nil)

(defn- fresh-database [f]
  (if-not admin-url
    (f)
    (let [name (str "skilj_clj_" (subs (ids/token-id) 0 12))
          {:keys [jdbc-url username password]} (db/parse-url admin-url)
          admin (jdbc/get-datasource {:jdbcUrl jdbc-url :user username :password password})
          [base query] (str/split jdbc-url #"\?" 2)]
      (jdbc/execute! admin [(str "CREATE DATABASE " name)])
      (try
        (binding [*url* (assoc (db/parse-url admin-url)
                               :jdbc-url (str (subs base 0 (inc (str/last-index-of base "/"))) name
                                              (when query (str "?" query))))]
          (f))
        (finally (jdbc/execute! admin [(str "DROP DATABASE " name " WITH (FORCE)")]))))))

(use-fixtures :each fresh-database)

(def ^:private ref-schema
  {"type" "object" "required" ["$blob" "sha256" "size" "media_type"]
   "properties" {"$blob" {"type" "string"} "sha256" {"type" "string"} "size" {"type" "integer"}
                 "media_type" {"type" "string"}}})

(def ^:private filed-schema
  {"type" "object"
   "properties" {"id" {"type" "string"} "customer" {"type" "string"}
                 "contract" {"$ref" "#/definitions/BlobRef"}
                 "attachments" {"type" "array" "items" {"$ref" "#/definitions/BlobRef"}}
                 "scan" {"$ref" "#/definitions/BlobRef"}}
   "definitions" {"BlobRef" ref-schema}})

(def ^:private blob-fields
  [{:field "contract"} {:field "attachments"} {:field "scan" :subject-key "customer" :subject-field "customer"}])

(def ^:private docs-context
  {:event-types [{:name "Filed" :schema filed-schema :tag-mappings [{:key "id" :field "id"}]
                  :blob-fields blob-fields
                  :external-creation-allowed true :direct-creation-allowed true :event-read-allowed true}]
   :command-types [{:name "File" :schema filed-schema :tag-mappings [{:key "id" :field "id"}]
                    :blob-fields blob-fields :rest-trigger-allowed true
                    :consistency-query [(skilj/nothing)]
                    :decide (fn [payload _ _] (skilj/accept (skilj/event "Filed" payload)))}]})

(defn- start [& {:as opts}]
  (skilj/start! (merge {:database-url *url* :contexts {"docs" docs-context} :background? false
                        :key-provider (enc/in-memory-provider)}
                       opts)))

(defn- q [app sql & params] (db/query (:ds app) (into [sql] params)))

(defn- sha256 [^bytes b]
  (apply str (map #(format "%02x" (bit-and % 0xff)) (.digest (MessageDigest/getInstance "SHA-256") b))))

(defn- error-of [f]
  (try (f) nil (catch clojure.lang.ExceptionInfo e (ex-data e))))

(defn- read-bytes [app id]
  (when-let [{:keys [stream]} (skilj/read-blob app "docs" id)]
    (with-open [^java.io.InputStream s stream] (.readAllBytes s))))

(defmacro ^:private with-app [[app & opts] & body]
  `(when *url*
     (let [~app (start ~@opts)]
       (try ~@body (finally (skilj/stop! ~app))))))

(deftest blob-fields-are-registered-as-skilj-stores-them
  (with-app [app]
    (is (= [{"field" "contract"} {"field" "attachments"}
            {"field" "scan" "subject_key" "customer" "subject_field" "customer"}]
           (json/read-str (:b (first (q app "SELECT blob_fields::text AS b FROM bc_docs.event_types"))))))
    (testing "a subject can't change"
      (let [changed (assoc-in docs-context [:command-types 0 :blob-fields 2 :subject-key] "supplier")
            e (try (skilj/start! {:database-url *url* :contexts {"docs" changed} :background? false}) nil
                   (catch clojure.lang.ExceptionInfo e (ex-data e)))]
        (is (= :invalid-blob-field (:skilj/error e)))))
    (testing "nor be dropped by leaving the field out: startup keeps it"
      (let [dropped (update-in docs-context [:event-types 0 :blob-fields] (partial take 2))
            other (skilj/start! {:database-url *url* :contexts {"docs" dropped} :background? false})]
        (skilj/stop! other)
        (is (= 3 (count (json/read-str (:b (first (q app "SELECT blob_fields::text AS b FROM bc_docs.event_types")))))))))))

(deftest a-blob-is-uploaded-referenced-and-read
  (with-app [app]
    (let [data (.getBytes "the contract text" "UTF-8")
          r (skilj/upload-blob! app "docs" "text/plain" data)
          id (get r "$blob")]
      (is (= {"$blob" id "sha256" (sha256 data) "size" (alength data) "media_type" "text/plain"} r))
      (is (= ["$blob" "sha256" "size" "media_type"] (keys r)) "the field order skilj answers")
      (is (= "pending" (:state (first (q app "SELECT state FROM bc_docs.blobs WHERE id = ?" id)))))
      (is (java.util.Arrays/equals data (read-bytes app id)))
      (testing "a command and its event reference it"
        (let [out (skilj/submit! app "docs" "File" {:id "d1" :contract r :attachments [r]})]
          (is (= :accepted (:outcome out)))
          (is (= "referenced" (:state (first (q app "SELECT state FROM bc_docs.blobs WHERE id = ?" id)))))
          (is (= [[nil true "attachments"] [nil true "contract"] [0 false "attachments"] [0 false "contract"]]
                 (map (juxt :event_sequence (comp some? :command_id) :field)
                      (q app "SELECT event_sequence, command_id, field FROM bc_docs.blob_references
                              ORDER BY event_sequence NULLS FIRST, field"))))))
      (testing "what isn't a reference to one of its blobs is refused, taking no sequence"
        (let [refusal (fn [payload] (error-of #(skilj/submit! app "docs" "File" payload)))
              reason (fn [payload] (:reason (refusal payload)))]
          (is (= :blob-reference-invalid (:skilj/error (refusal {:id "d2" :contract (assoc r "$blob" "nope")}))))
          (is (= "this bounded context has no such blob" (reason {:id "d2" :contract (assoc r "$blob" "nope")})))
          (is (= "its size, sha256 or media type differs from the stored blob's"
                 (reason {:id "d2" :contract (assoc r "size" 3)})))
          (is (= "the blob's subject differs from the one this field declares"
                 (reason {:id "d2" :customer "c1" :scan r})))
          (is (= 1 (count (skilj/events app "docs")))))))))

(deftest a-subject-blob-is-encrypted-and-forgotten-with-its-subject
  (with-app [app]
    (let [data (byte-array (map unchecked-byte (range 70000)))
          r (skilj/upload-blob! app "docs" "application/octet-stream" data {:subject-key "customer" :subject-value "c1"})
          id (get r "$blob")
          stored (:bytes (first (q app "SELECT bytes FROM bc_docs.blob_bytes WHERE storage_key = ?" id)))]
      (is (= 70000 (get r "size")) "the reference names the plaintext size")
      (is (= (blobs/stored-size 70000) (alength ^bytes stored)) "the store holds sealed frames")
      (is (= (sha256 stored) (get r "sha256")) "the hash is of the stored bytes")
      (is (= ["customer" "c1"] ((juxt :subject_key :subject_value)
                                (first (q app "SELECT subject_key, subject_value FROM bc_docs.blobs WHERE id = ?" id)))))
      (is (java.util.Arrays/equals data (read-bytes app id)))
      (is (= :accepted (:outcome (skilj/submit! app "docs" "File" {:id "d1" :customer "c1" :scan r}))))
      (is (= "the blob's subject differs from the one this field declares"
             (:reason (error-of #(skilj/submit! app "docs" "File" {:id "d2" :customer "c2" :scan r})))))
      (testing "forgetting the subject deletes it, and collection removes its bytes"
        (skilj/forget-subject! app "docs" "customer" "c1")
        (is (nil? (skilj/read-blob app "docs" id)))
        (is (= "the blob was deleted"
               (:reason (error-of #(skilj/submit! app "docs" "File" {:id "d3" :customer "c1" :scan r})))))
        (skilj/collect-blobs! app)
        (is (empty? (q app "SELECT 1 FROM bc_docs.blob_bytes WHERE storage_key = ?" id)))
        (is (some? (:bytes_removed_at (first (q app "SELECT bytes_removed_at FROM bc_docs.blobs WHERE id = ?" id)))))))))

(deftest orphans-are-collected-and-pinned-blobs-kept
  (with-app [app]
    (let [orphan (skilj/upload-blob! app "docs" "text/plain" "orphan")
          pinned (skilj/upload-blob! app "docs" "text/plain" "pinned")
          fresh (skilj/upload-blob! app "docs" "text/plain" "fresh")]
      ;; A pending proposal holds the blob it names.
      (q app "INSERT INTO bc_docs.command_approval_policies (command_type_name) VALUES ('File') RETURNING command_type_name")
      (is (= :pending-approval (:outcome (skilj/submit! app "docs" "File" {:id "p1" :contract pinned}))))
      (is (= 1 (count (q app "SELECT 1 FROM bc_docs.blob_pins WHERE blob_id = ? AND holder_kind = 'command_proposal'"
                         (get pinned "$blob")))))
      (q app "UPDATE bc_docs.blobs SET grace_from = now() - interval '2 days' WHERE id IN (?, ?) RETURNING id"
         (get orphan "$blob") (get pinned "$blob"))
      (skilj/collect-blobs! app)
      (is (= {(get orphan "$blob") "deleted" (get pinned "$blob") "pending" (get fresh "$blob") "pending"}
             (into {} (map (juxt :id :state)) (q app "SELECT id, state FROM bc_docs.blobs"))))
      (q app "DELETE FROM bc_docs.command_approval_policies RETURNING command_type_name")
      (is (= "the blob was deleted" (:reason (error-of #(skilj/submit! app "docs" "File" {:id "o" :contract orphan})))))
      (testing "a proposal that is resolved releases its pin with a fresh grace period"
        (q app "UPDATE bc_docs.command_proposals SET status = 'rejected' RETURNING id")
        (skilj/collect-blobs! app)
        (is (empty? (q app "SELECT 1 FROM bc_docs.blob_pins")))
        (is (= "pending" (:state (first (q app "SELECT state FROM bc_docs.blobs WHERE id = ?" (get pinned "$blob"))))))))))

(deftest an-upload-past-the-limit-is-refused
  (with-app [app :max-blob-bytes 10]
    (is (= {:skilj/error :blob-too-large :limit 10}
           (error-of #(skilj/upload-blob! app "docs" "text/plain" "more than ten bytes"))))
    (is (empty? (q app "SELECT 1 FROM bc_docs.blob_bytes")))))

(defn- rest-call [app method path & {:keys [query headers body]}]
  (let [{:keys [status headers body]} ((skilj/rest-handler app) {:method method :path path :query (or query "")
                                                                  :headers (or headers {}) :body (or body "")})]
    {:status status :headers headers
     :body (cond (instance? java.io.InputStream body) (.readAllBytes ^java.io.InputStream body)
                 (and (string? body) (str/starts-with? body "{")) (json/read-str body)
                 :else body)}))

(deftest the-rest-routes-upload-and-serve-blobs
  (with-app [app]
    (let [{writer :credential} (skilj/create-direct-creation-token! app "docs" "Filed")
          {reader :credential} (skilj/create-event-read-token! app "docs" "Filed")
          bearer (fn [c] {"authorization" (str "Bearer " c)})
          upload (fn [& {:keys [query headers body]}]
                   (rest-call app "POST" "/v1/blobs/docs" :query query :body (or body "pdf bytes")
                              :headers (merge (bearer writer) {"content-type" "application/pdf"} headers)))
          {:keys [status body]} (upload)
          r body]
      (is (= 201 status))
      (is (= "application/pdf" (get r "media_type")))
      (testing "refusals"
        (is (= [401 "missing_credential"] ((juxt :status (comp #(get % "code") :body))
                                           (rest-call app "POST" "/v1/blobs/docs" :body "x"))))
        (is (= [400 "invalid_request" "a blob upload needs a Content-Type"]
               ((juxt :status #(get-in % [:body "code"]) #(get-in % [:body "message"]))
                (rest-call app "POST" "/v1/blobs/docs" :headers (bearer writer) :body "x"))))
        (is (= [400 "invalid_request" "this token's type declares no blob field for this subject"]
               ((juxt :status #(get-in % [:body "code"]) #(get-in % [:body "message"]))
                (upload :query "subjectKey=supplier&subjectValue=s1"))))
        (is (= [400 "subject_key_reserved"]
               ((juxt :status #(get-in % [:body "code"])) (upload :query "subjectKey=secret&subjectValue=s1"))))
        (is (= [400 "invalid_request"]
               ((juxt :status #(get-in % [:body "code"])) (upload :query "subjectKey=customer"))))
        (is (= [401 "unrecognised_credential"]
               ((juxt :status #(get-in % [:body "code"])) (upload :headers (bearer reader))))))
      (testing "a blob nothing references is nobody's to read"
        (is (= [404 "blob_not_found"]
               ((juxt :status #(get-in % [:body "code"]))
                (rest-call app "GET" (str "/v1/blobs/docs/" (get r "$blob")) :headers (bearer reader))))))
      (is (= 201 (:status (rest-call app "POST" "/v1/events/direct"
                                     :headers (merge (bearer writer) {"content-type" "application/json"})
                                     :body (json/write-str {"payload" {"id" "d1" "contract" r}})))))
      (testing "an event read token of the referencing type reads it"
        (let [{:keys [status headers body]} (rest-call app "GET" (str "/v1/blobs/docs/" (get r "$blob"))
                                                       :headers (bearer reader))]
          (is (= 200 status))
          (is (= "pdf bytes" (String. ^bytes body "UTF-8")))
          (is (= {"content-disposition" "attachment" "x-content-type-options" "nosniff"
                  "content-type" "application/pdf" "content-length" "9"}
                 headers))))
      (testing "a subject blob is never served to a token: REST never decrypts"
        (let [s (:body (upload :query "subjectKey=customer&subjectValue=c1"))]
          (is (= 201 (:status (rest-call app "POST" "/v1/events/direct"
                                         :headers (merge (bearer writer) {"content-type" "application/json"})
                                         :body (json/write-str {"payload" {"id" "d2" "customer" "c1" "scan" s}})))))
          (is (= 404 (:status (rest-call app "GET" (str "/v1/blobs/docs/" (get s "$blob")) :headers (bearer reader))))))))))

(deftest blob-access-looks-through-references-a-page-at-a-time
  ;; skilj's blob_access_batches_page_lookups (docs/architecture.md §279): a
  ;; page's records are read together, and the answers stay those of looking
  ;; at each reference in turn, by reference id, past a full page.
  (with-app [app :contexts {"docs" (update docs-context :event-types conj
                                           (assoc (first (:event-types docs-context)) :name "OtherFiled"))}]
    (let [ds (:ds app)
          r (skilj/upload-blob! app "docs" "text/plain" "paged")
          id (get r "$blob")
          _ (skilj/submit! app "docs" "File" {:id "d1" :contract r})
          {writer :credential} (skilj/create-direct-creation-token! app "docs" "OtherFiled")
          _ (rest-call app "POST" "/v1/events/direct"
                       :headers {"authorization" (str "Bearer " writer) "content-type" "application/json"}
                       :body (json/write-str {"payload" {"id" "d2" "contract" r}}))
          ref-of (fn [where] (first (q app (str "SELECT event_sequence, command_id FROM bc_docs.blob_references"
                                                " WHERE blob_id = ? AND " where) id)))
          by-filed (ref-of "event_sequence = (SELECT sequence FROM bc_docs.events WHERE event_type_name = 'Filed')")
          by-other (ref-of "event_sequence = (SELECT sequence FROM bc_docs.events WHERE event_type_name = 'OtherFiled')")
          by-command (ref-of "command_id IS NOT NULL")
          references! (fn [& runs]
                        (q app "DELETE FROM bc_docs.blob_references WHERE blob_id = ? RETURNING id" id)
                        (doseq [[n {:keys [event_sequence command_id]}] (partition 2 runs), _ (range n)]
                          (q app "INSERT INTO bc_docs.blob_references (blob_id, event_sequence, command_id, field)
                                  VALUES (?, ?, ?, 'contract') RETURNING id" id event_sequence command_id)))
          {reader :credential} (skilj/create-event-read-token! app "docs" "Filed")
          token-reads? #(= 200 (:status (rest-call app "GET" (str "/v1/blobs/docs/" id)
                                                   :headers {"authorization" (str "Bearer " reader)})))
          role-with (fn [level]
                      (let [role-id (ids/token-id)]
                        (q app "INSERT INTO roles (id, external_subject, name, superadmin, status, created_at)
                                VALUES (?, ?, ?, false, 'active', now()) RETURNING id" role-id role-id (name level))
                        (q app "INSERT INTO role_access_mappings (role_id, bounded_context, level, can_read_sensitive,
                                capabilities, delegable, status, created_at)
                                VALUES (?, 'docs', ?, false, '{}', '{}', 'active', now()) RETURNING role_id"
                           role-id (name level))
                        role-id))
          grant-reads? (fn [role-id]
                         (#'skilj.rest/blob-readable-by-grant? app "docs" id (access/grant ds role-id "docs")
                                                                (access/role ds role-id)))
          reader-role (role-with :read)
          admin-role (role-with :admin)]
      (testing "a token reads through an event of its own type, past a full page of others"
        (references! 100 by-other)
        (is (not (token-reads?)) "exactly one page, none its type")
        (references! 100 by-other 1 by-filed)
        (is (token-reads?) "its type at reference 101")
        (references! 1 by-filed 100 by-other)
        (is (token-reads?) "its type at reference 1")
        (references! 100 by-command)
        (is (not (token-reads?)) "a command never shows a token the blob"))
      (testing "only an admin grant reads through a command"
        (references! 100 by-command)
        (is (not (grant-reads? reader-role)))
        (is (grant-reads? admin-role))
        (references! 100 by-command 1 by-other)
        (is (grant-reads? reader-role) "an event at reference 101")
        (references! 101 by-command)
        (is (not (grant-reads? reader-role)) "past a full page, still none it may read")))))

(deftest an-external-event-with-a-subject-blob-field-has-its-source-redacted
  (with-app [app]
    (let [t (skilj/create-external-event-token! app "docs" "Filed")
          r (skilj/upload-blob! app "docs" "text/plain" "scan" {:subject-key "customer" :subject-value "c1"})]
      (skilj/submit-external-event! app (:credential t) {:payload {:id "d1" :customer "c1" :scan r}
                                                        :source-content "{\"raw\":true}"})
      (is (= "[redacted]" (:origin_source_content (first (q app "SELECT origin_source_content FROM bc_docs.events"))))))))
