(ns skilj.master-keys-test
  "The master keys' background lifecycle (docs/architecture.md §230), against
  a real Postgres (SKILJ_TEST_DATABASE_URL, as skilj.integration-test)."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [next.jdbc :as jdbc]
            [skilj.core :as skilj]
            [skilj.db :as db]
            [skilj.encryption :as enc]
            [skilj.ids :as ids]
            [skilj.json :as json]
            [skilj.master-keys :as mk])
  (:import (java.time Duration)))

(def ^:private admin-url (System/getenv "SKILJ_TEST_DATABASE_URL"))
(def ^:dynamic *url* nil)

(defn- with-url-db [url db-name]
  (let [{:keys [jdbc-url] :as spec} (db/parse-url url)
        [base query] (str/split jdbc-url #"\?" 2)]
    (assoc spec :jdbc-url (str (subs base 0 (inc (str/last-index-of base "/"))) db-name
                               (when query (str "?" query))))))

(defn- fresh-database [f]
  (if-not admin-url
    (println "SKILJ_TEST_DATABASE_URL not set; skipping database tests")
    (let [name (str "skilj_clj_" (subs (ids/token-id) 0 12))
          admin (jdbc/get-datasource (let [{:keys [jdbc-url username password]} (db/parse-url admin-url)]
                                       {:jdbcUrl jdbc-url :user username :password password}))]
      (jdbc/execute! admin [(str "CREATE DATABASE " name)])
      (try
        (binding [*url* (with-url-db admin-url name)]
          (f))
        (finally
          (jdbc/execute! admin [(str "DROP DATABASE " name " WITH (FORCE)")]))))))

(use-fixtures :each fresh-database)

(defmacro ^:private when-db [& body] `(when *url* ~@body))

(def ^:private patient-schema
  {"type" "object" "properties" {"patient_id" {"type" "string"} "name" {"type" "string"}}
   "required" ["patient_id" "name"]})

(def ^:private clinic
  (let [name-field [{:field "name" :subject-key "patient" :subject-field "patient_id"}]]
    {:event-types [{:name "Registered" :schema patient-schema
                    :tag-mappings [{:key "patient" :field "patient_id"}]
                    :sensitive-fields name-field}]
     :command-types [{:name "Register" :schema patient-schema
                      :tag-mappings [{:key "patient" :field "patient_id"}]
                      :sensitive-fields name-field
                      :decide (fn [p _ _] (skilj/accept (skilj/event "Registered" p)))}]}))

(defn- start [provider & {:as opts}]
  (skilj/start! (merge {:database-url *url* :contexts {"clinic" clinic} :background? false
                        :key-provider provider
                        :master-key-rotation {:retire-after Duration/ZERO}}
                       opts)))

(defn- q [app sql & params] (db/query (:ds app) (into [sql] params)))

(defn- trail
  "The master-key trail: each event's type and payload, in order."
  [app]
  (mapv (fn [{:keys [event_type_name payload]}] [event_type_name (json/read-str payload)])
        (q app "SELECT event_type_name, payload FROM bc_admin.events
                WHERE event_type_name LIKE 'Encryption%' ORDER BY sequence")))

(defn- key-rows [app]
  (q app "SELECT subject_value, key_provider, master_key_version, unreadable_since IS NOT NULL AS marked
          FROM bc_clinic.encryption_keys WHERE status = 'active' ORDER BY subject_value"))

(defn- state [app provider] (mk/state (:ds app) provider))

(defn- register! [app id name]
  (is (= :accepted (:outcome (skilj/submit! app "clinic" "Register" {:patient_id id :name name})))))

(defn- names [app]
  (mapv #(get-in (skilj/reveal app "clinic" %) [:payload :name]) (skilj/events app "clinic")))

(defn- error-of [f]
  (try (f) nil (catch clojure.lang.ExceptionInfo e (:skilj/error (ex-data e)))))

(deftest a-rotation-is-rewrapped-then-retired
  (when-db
    (let [provider (enc/in-memory-provider)
          app (start provider)]
      (try
        (testing "startup records the default key's version in use"
          (is (= [["EncryptionMasterKeyRotated" {"provider" "in-memory" "version" 1 "previous_version" nil
                                                 "reason" "adopted" "retire_immediately" false
                                                 "actor_role_id" nil}]]
                 (trail app)))
          (is (= {:version 1 :retired_below 1} (select-keys (state app "in-memory") [:version :retired_below]))))
        (register! app "p1" "Ada")
        (register! app "p2" "Grace")
        (testing "the first check finds nothing behind and marks the rewrap done"
          (skilj/run-master-keys! app)
          (is (some? (:rewrapped_at (state app "in-memory"))))
          (is (= 1 (count (trail app))) "nothing rewrapped, nothing recorded"))
        (let [old-wrap (:wrapped_key (first (q app "SELECT wrapped_key FROM bc_clinic.encryption_keys WHERE subject_value = 'p1'")))]
          (mk/rotate! (:ds app) provider nil {:actor-role-id "r1"})
          (testing "a rotation leaves the data keys behind until the check"
            (is (= [1 1] (mapv :master_key_version (key-rows app))))
            (is (nil? (:rewrapped_at (state app "in-memory")))))
          (testing "the check rewraps them, records it, and marks the rewrap done"
            (skilj/run-master-keys! app)
            (is (= [{:subject_value "p1" :key_provider "in-memory" :master_key_version 2 :marked false}
                    {:subject_value "p2" :key_provider "in-memory" :master_key_version 2 :marked false}]
                   (key-rows app)))
            (is (= ["EncryptionDataKeysRewrapped" {"provider" "in-memory" "version" 2 "bounded_context" "clinic"
                                                   "rewrapped" 2 "unreadable" 0 "retiring_provider" nil}]
                   (last (trail app))))
            (is (some? (:rewrapped_at (state app "in-memory"))))
            (is (= ["Ada" "Grace"] (names app)) "the same data keys, so everything still reads"))
          (testing "after the grace, the next check retires the versions below"
            (skilj/run-master-keys! app)
            (is (= 2 (:retired_below (state app "in-memory"))))
            (is (= ["EncryptionMasterKeyRetired" {"provider" "in-memory" "below_version" 2}] (last (trail app))))
            (is (= {:latest 2 :min-decryption 2} ((:versions provider))))
            (is (= :encryption-key-version-retired
                   (error-of #((:unwrap provider) {:version 1 :ciphertext old-wrap})))
                "the old wrap no longer opens")
            (is (= ["Ada" "Grace"] (names app))))
          (testing "a further check changes nothing"
            (let [before (trail app)]
              (skilj/run-master-keys! app)
              (is (= before (trail app))))))
        (finally (skilj/stop! app))))))

(deftest rotations-made-elsewhere-and-on-schedule
  (when-db
    (let [provider (enc/in-memory-provider)
          app (start provider :master-key-rotation {:every (Duration/ofMillis 1) :retire-after (Duration/ofDays 1)})]
      (try
        (register! app "p1" "Ada")
        (testing "a rotation at the provider is recorded as external"
          ((:rotate provider))
          ;; recorded, and the rewrap starts; the schedule waits for it
          (skilj/run-master-keys! app)
          (is (= ["EncryptionMasterKeyRotated" "external" 2]
                 (let [[[t p]] (filter #(= "external" (get-in % [1 "reason"])) (trail app))]
                   [t (get p "reason") (get p "version")])))
          (is (= [2] (mapv :master_key_version (key-rows app)))))
        (testing "once rewrapped and due, the key is rotated on schedule"
          (Thread/sleep 5)
          (skilj/run-master-keys! app)
          (is (= 3 (:version (state app "in-memory"))))
          (is (some #(= "scheduled" (get-in % [1 "reason"])) (trail app))))
        (testing "the retirement waits for its grace"
          (skilj/run-master-keys! app)
          (is (= 1 (:retired_below (state app "in-memory")))))
        (finally (skilj/stop! app))))))

(deftest unreadable-data-keys-are-marked-and-cleared-when-they-read-after-all
  (when-db
    (let [provider (enc/in-memory-provider)
          app (start provider)]
      (try
        (register! app "p1" "Ada")
        (register! app "p2" "Grace")
        (let [[{good :wrapped_key}] (q app "SELECT wrapped_key FROM bc_clinic.encryption_keys WHERE subject_value = 'p2'")
              bad (byte-array (alength ^bytes good))]
          (db/execute! (:ds app) ["UPDATE bc_clinic.encryption_keys SET wrapped_key = ? WHERE subject_value = 'p2'" bad])
          (mk/rotate! (:ds app) provider nil {})
          (testing "a data key no key unwraps is marked, and doesn't hold up the rewrap"
            (skilj/run-master-keys! app)
            (is (= [{:subject_value "p1" :key_provider "in-memory" :master_key_version 2 :marked false}
                    {:subject_value "p2" :key_provider "in-memory" :master_key_version 1 :marked true}]
                   (key-rows app)))
            (is (= {"rewrapped" 1 "unreadable" 1}
                   (select-keys (second (last (filter #(= "EncryptionDataKeysRewrapped" (first %)) (trail app))))
                                ["rewrapped" "unreadable"])))
            (is (some? (:rewrapped_at (state app "in-memory")))))
          (testing "put right, it reads again: the mark is cleared and the rewrap is pending again"
            (db/execute! (:ds app) ["UPDATE bc_clinic.encryption_keys SET wrapped_key = ? WHERE subject_value = 'p2'" good])
            (is (= ["Ada" "Grace"] (names app)))
            (is (false? (:marked (second (key-rows app)))))
            (is (nil? (:rewrapped_at (state app "in-memory")))))
          (testing "the next check brings it to the current version"
            (skilj/run-master-keys! app)
            (is (= [2 2] (mapv :master_key_version (key-rows app))))))
        (finally (skilj/stop! app))))))

(deftest a-context-key-is-moved-to-and-deleted-once-unused
  (when-db
    (let [provider (enc/in-memory-provider)
          app (start provider)
          ks (:key-service app)]
      (try
        (register! app "p1" "Ada")
        (testing "an assigned key of its own: the data keys move to it"
          (mk/assign! (:ds app) ks "clinic" "clinic-key" true "r1")
          (skilj/run-master-keys! app)
          (is (= [{:subject_value "p1" :key_provider "in-memory:clinic-key" :master_key_version 1 :marked false}]
                 (key-rows app)))
          (register! app "p2" "Grace")
          (is (= ["in-memory:clinic-key" "in-memory:clinic-key"] (mapv :key_provider (key-rows app))))
          (is (= ["Ada" "Grace"] (names app))))
        (testing "back on the default key: moved back, and the unused key is deleted after its grace"
          (mk/assign! (:ds app) ks "clinic" nil false "r1")
          (skilj/run-master-keys! app)
          (is (= ["in-memory" "in-memory"] (mapv :key_provider (key-rows app))))
          (is (some? (:delete_after (state app "in-memory:clinic-key"))) "scheduled once nothing is wrapped by it")
          (skilj/run-master-keys! app)
          (is (nil? (state app "in-memory:clinic-key")))
          (is (= ["EncryptionKeyDeleted" {"provider" "in-memory:clinic-key" "deleted_at_provider" true}]
                 (last (trail app))))
          (is (true? ((:create ((:key provider) "clinic-key")))) "gone at the provider")
          (is (= ["Ada" "Grace"] (names app))))
        (finally (skilj/stop! app))))))

(deftest the-rotation-configuration-is-checked
  (is (= :invalid-master-key-configuration
         (error-of #(mk/rotation-config {:check-interval Duration/ZERO}))))
  (is (= :invalid-master-key-configuration
         (error-of #(mk/rotation-config {:every Duration/ZERO}))))
  (is (= (Duration/ofDays 30) (:retire-after (mk/rotation-config nil)))))

(deftest startup-refuses-data-keys-it-could-not-read
  (when-db
    (let [file (java.io.File/createTempFile "skilj-key" ".json")
          material (enc/random-bytes 32)
          _ (.delete file)
          app (start (enc/key-file-provider (.getPath file)))]
      (try
        (register! app "p1" "Ada")
        (register! app "p2" "Grace")
        (skilj/stop! app)
        (testing "data keys wrapped by another provider"
          (is (= :encryption-key-provider-changed (error-of #(start (enc/in-memory-provider))))))
        (testing "the key file recreated at its path: the same name, other material"
          (let [original (slurp file)]
            (.delete file)
            (is (= :encryption-key-material-changed (error-of #(start (enc/key-file-provider (.getPath file))))))
            (spit file original)))
        (testing "the right key starts, and records nothing new"
          (let [app (start (enc/key-file-provider (.getPath file)))]
            (try (is (= ["Ada" "Grace"] (names app)))
                 (is (= 1 (count (trail app))))
                 (finally (skilj/stop! app)))))
        (testing "a data key under a retired version says nothing about the material"
          (let [ds (db/datasource *url*)]
            (try (db/execute! ds ["UPDATE bc_clinic.encryption_keys SET master_key_version = 7"])
                 (finally (db/close-datasource ds))))
          (let [app (start (enc/key-file-provider (.getPath file)))]
            (skilj/stop! app)))
        (testing "a key nothing records is another provider's"
          (let [ds (db/datasource *url*)]
            (try (db/execute! ds ["UPDATE bc_clinic.encryption_keys SET master_key_version = 1,
                                   key_provider = 'file:elsewhere' WHERE subject_value = 'p2'"])
                 (finally (db/close-datasource ds))))
          (is (= :encryption-key-provider-changed (error-of #(start (enc/key-file-provider (.getPath file)))))))
        (testing "data keys from before key providers need the legacy master key"
          (let [ds (db/datasource *url*)]
            (try (db/execute! ds ["UPDATE bc_clinic.encryption_keys SET key_provider = NULL, master_key_version = NULL"])
                 (finally (db/close-datasource ds))))
          (is (= :encryption-legacy-master-key-required (error-of #(start (enc/key-file-provider (.getPath file)))))))
        (testing "marked unreadable, they are left to the rewrap"
          (let [ds (db/datasource *url*)]
            (try (db/execute! ds ["UPDATE bc_clinic.encryption_keys SET unreadable_since = now()"])
                 (finally (db/close-datasource ds))))
          (skilj/stop! (start (enc/in-memory-provider material))))
        (finally
          (.delete file))))))

(defn- make-legacy!
  "Stores every active data key of the clinic as a version of skilj before
  key providers did: wrapped by the raw master key `legacy`, its nonce in
  `wrap_nonce`, naming no provider or version."
  [ks ^bytes legacy]
  (let [ds (db/datasource *url*)]
    (try
      (doseq [row (db/query ds ["SELECT id, wrapped_key, wrap_nonce, key_provider, master_key_version
                                 FROM bc_clinic.encryption_keys WHERE status = 'active'"])]
        (let [data-key (enc/unwrap-stored ks ds row false)
              nonce (enc/random-bytes 12)]
          (db/execute! ds ["UPDATE bc_clinic.encryption_keys SET key_provider = NULL, master_key_version = NULL,
                            wrapped_key = ?, wrap_nonce = ? WHERE id = ?"
                           (enc/seal legacy nonce data-key) nonce (:id row)])))
      (finally (db/close-datasource ds)))))

(deftest data-keys-from-before-key-providers-are-read-with-the-legacy-master-key
  (when-db
    (let [material (enc/random-bytes 32)
          legacy (enc/random-bytes 32)
          hex (fn [^bytes b] (apply str (map #(format "%02x" (bit-and % 0xff)) b)))
          app (start (enc/in-memory-provider material))]
      (register! app "p1" "Ada")
      (register! app "p2" "Grace")
      (skilj/stop! app)
      (make-legacy! (enc/key-service (enc/in-memory-provider material)) legacy)
      (testing "without the legacy master key, the start is refused"
        (is (= :encryption-legacy-master-key-required (error-of #(start (enc/in-memory-provider material))))))
      (testing "another legacy master key unwraps none of them"
        (is (= :encryption-legacy-master-key-changed
               (error-of #(start (enc/in-memory-provider material)
                                 :legacy-encryption-master-key (enc/random-bytes 32))))))
      (testing "a legacy master key that isn't 32 bytes is refused"
        (is (= :invalid-config (error-of #(start (enc/in-memory-provider material)
                                                 :legacy-encryption-master-key "abcd")))))
      (let [app (start (enc/in-memory-provider material) :legacy-encryption-master-key (hex legacy))]
        (try
          (testing "with it, they read, and new data keys are the provider's"
            (is (= ["Ada" "Grace"] (names app)))
            (register! app "p3" "Hedy")
            (is (= [{:subject_value "p1" :key_provider nil :master_key_version nil :marked false}
                    {:subject_value "p2" :key_provider nil :master_key_version nil :marked false}
                    {:subject_value "p3" :key_provider "in-memory" :master_key_version 1 :marked false}]
                   (key-rows app))))
          (testing "the check rewraps them with the provider"
            (skilj/run-master-keys! app)
            (is (= ["in-memory" "in-memory" "in-memory"] (mapv :key_provider (key-rows app))))
            (is (= [nil nil nil] (mapv :wrap_nonce (q app "SELECT wrap_nonce FROM bc_clinic.encryption_keys"))))
            (is (= ["EncryptionDataKeysRewrapped" {"provider" "in-memory" "version" 1 "bounded_context" "clinic"
                                                   "rewrapped" 2 "unreadable" 0 "retiring_provider" nil}]
                   (last (trail app))))
            (is (= ["Ada" "Grace" "Hedy"] (names app))))
          (finally (skilj/stop! app))))
      (testing "once rewrapped, the legacy master key can be removed"
        (let [app (start (enc/in-memory-provider material))]
          (try (is (= ["Ada" "Grace" "Hedy"] (names app)))
               (finally (skilj/stop! app))))))))
