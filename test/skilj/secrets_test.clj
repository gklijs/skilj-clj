(ns skilj.secrets-test
  "Secrets (docs/architecture.md §211), after skilj-core's own tests of them:
  `secrets::unit_tests`, the secrets half of `tests/persistence.rs` and
  `tests/context_lifetime.rs`'s stale revoke. The database tests run
  against a real Postgres (SKILJ_TEST_DATABASE_URL, as skilj.integration-test)."
  (:require [clojure.pprint]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [next.jdbc :as jdbc]
            [skilj.core :as skilj]
            [skilj.db :as db]
            [skilj.encryption :as enc]
            [skilj.ids :as ids]
            [skilj.json :as json]
            [skilj.secrets :as secrets])
  (:import (java.time Duration Instant)))

;; --- without a database ------------------------------------------------------

(deftest name-validation-accepts-reasonable-names-and-rejects-the-rest
  (is (secrets/valid-secret-name? "github-oauth-refresh-token"))
  (is (secrets/valid-secret-name? "a.b_c-1"))
  (is (secrets/valid-secret-name? (apply str (repeat 256 "x"))))
  (is (not (secrets/valid-secret-name? "")))
  (is (not (secrets/valid-secret-name? "has#hash")) "the subject separator")
  (is (not (secrets/valid-secret-name? "has space")))
  (is (not (secrets/valid-secret-name? "ünïcode")))
  (is (not (secrets/valid-secret-name? (apply str (repeat 257 "x")))))
  (is (not (secrets/valid-secret-name? nil))))

(deftest subject-value-cannot-collide-because-names-cannot-contain-hash
  (is (= "oauth#2" (secrets/subject-value "oauth" 2)))
  (is (not (secrets/valid-secret-name? "oauth#2"))))

(deftest only-the-secret-namespace-is-reserved
  (is (secrets/reserved-subject-key? secrets/subject-key))
  (is (= "secret" secrets/subject-key))
  (is (not (secrets/reserved-subject-key? "customer")))
  (is (not (secrets/reserved-subject-key? "secrets"))))

(defn- active-secret [expires-at]
  {:name "github-oauth-refresh-token" :version 1 :status :active :expires-at expires-at})

(deftest refresh-is-due-within-the-lead-time-of-expiry
  (let [now (Instant/now)
        lead (Duration/ofMinutes 5)]
    (is (not (secrets/secret-needs-refresh? (active-secret nil) now lead)))
    (is (not (secrets/secret-needs-refresh? (active-secret (.plus now (Duration/ofMinutes 6))) now lead)))
    (testing "still valid, but inside the margin: due now, not at expiry"
      (is (secrets/secret-needs-refresh? (active-secret (.plus now (Duration/ofMinutes 4))) now lead)))
    (is (secrets/secret-needs-refresh? (active-secret (.minus now (Duration/ofSeconds 1))) now lead))
    (testing "a zero lead time is only once expired"
      (is (not (secrets/secret-needs-refresh? (active-secret (.plus now (Duration/ofSeconds 1))) now Duration/ZERO))))
    (testing "the longest lead time is due"
      (is (secrets/secret-needs-refresh? (active-secret (.plus now (Duration/ofHours 8760))) now
                                         (Duration/ofSeconds Long/MAX_VALUE 999999999))))
    (testing "now as an OffsetDateTime"
      (is (secrets/secret-needs-refresh? (active-secret (.plus now (Duration/ofMinutes 4))) (ids/now) lead)))))

(deftest a-rotated-version-never-needs-a-refresh
  (let [now (Instant/now)]
    (is (not (secrets/secret-needs-refresh? (assoc (active-secret (.minus now (Duration/ofSeconds 1))) :status :rotated)
                                            now Duration/ZERO)))
    (is (not (secrets/secret-needs-refresh? (assoc (active-secret (.minus now (Duration/ofSeconds 1))) :status :revoked)
                                            now Duration/ZERO)))))

(deftest a-secret-value-exposes-only-through-an-explicit-call
  (let [value (skilj/secret-value "plaintext-credential")]
    (is (= "plaintext-credential" (skilj/expose value)))
    (testing "printing, logging and JSON never show it"
      (is (= "#<SecretValue>" (pr-str value) (str value) (print-str value)))
      (is (not (str/includes? (pr-str {:token value}) "plaintext")))
      (is (not (str/includes? (with-out-str (clojure.pprint/pprint {:token value})) "plaintext")))
      (is (not (str/includes? (str (ex-info "refused" {:token value})) "plaintext")))
      (is (not (str/includes? (try (json/write-str {"token" value}) (catch Exception e (str e))) "plaintext"))))
    (testing "closing it wipes the characters it holds, and it can't be exposed after"
      (let [buffer (.exposeChars value)]
        (.close value)
        (is (every? #(= (char 0) %) buffer))
        (is (thrown? IllegalStateException (skilj/expose value)))
        (.close value)))
    (is (thrown? IllegalArgumentException (skilj/secret-value nil)))))

;; --- with a database ---------------------------------------------------------

(def ^:private admin-url (System/getenv "SKILJ_TEST_DATABASE_URL"))
(def ^:dynamic *url* nil)

(defn- with-url-db [url db-name]
  (let [{:keys [jdbc-url] :as spec} (db/parse-url url)
        [base query] (str/split jdbc-url #"\?" 2)]
    (assoc spec :jdbc-url (str (subs base 0 (inc (str/last-index-of base "/"))) db-name
                               (when query (str "?" query))))))

(defn- fresh-database [f]
  (if-not admin-url
    (f)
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

(def ^:private vault
  {:event-types [{:name "Noted" :schema {"type" "object"}}]})

(defn- start [& {:as opts}]
  (skilj/start! (merge {:database-url *url* :contexts {"vault" vault} :background? false
                        :key-provider (enc/in-memory-provider (byte-array 32 (byte 21)))}
                       opts)))

(defn- role! [app]
  (let [id (ids/token-id)]
    (:id (db/query-one (:ds app) ["INSERT INTO roles (id, external_subject, name, superadmin, status, created_at)
                                   VALUES (?, ?, 'adapter', false, 'active', now()) RETURNING id" id (str "adapter-" id)]))))

(defn- version-key [app name version]
  (db/query-one (:ds app) ["SELECT status, wrapped_key FROM bc_vault.encryption_keys
                            WHERE subject_key = 'secret' AND subject_value = ? ORDER BY id DESC LIMIT 1"
                           (secrets/subject-value name version)]))

(defn- error-of [f]
  (try (f) nil (catch clojure.lang.ExceptionInfo e (:skilj/error (ex-data e)))))

(defn- fetch [app name role]
  (with-open [v (skilj/fetch-secret-value! app "vault" name role)] (skilj/expose v)))

(deftest putting-a-value-again-rotates-and-shreds-the-previous-versions-key
  (when-db
    (let [app (start) role (role! app) name "github-oauth-refresh"]
      (try
        (let [v1 (skilj/put-secret-value! app "vault" name (skilj/secret-value "refresh-token-1"))]
          (is (= {:bounded-context "vault" :name name :version 1 :status :active :expires-at nil
                  :rotated-at nil :revoked-at nil :last-read-at nil :last-read-by nil}
                 (dissoc v1 :created-at)))
          (is (instance? Instant (:created-at v1)))
          (is (= "active" (:status (version-key app name 1))) "the first version provisioned a key"))
        (let [v2 (skilj/put-secret-value! app "vault" name (skilj/secret-value "refresh-token-2"))]
          (is (= [2 :active] [(:version v2) (:status v2)])))
        (testing "the previous version's key is destroyed, its wrapped key gone"
          (is (= {:status "destroyed" :wrapped_key nil} (version-key app name 1))))
        (is (= [["rotated" true] ["active" false]]
               (mapv (juxt :status (comp some? :rotated_at))
                     (db/query (:ds app) ["SELECT status, rotated_at FROM bc_vault.secret_versions ORDER BY version"]))))
        (skilj/grant-secret-access! app "vault" name role)
        (is (= "refresh-token-2" (fetch app name role)))
        (finally (skilj/stop! app))))))

(deftest a-fetch-without-a-grant-is-refused-whether-or-not-the-secret-exists
  (when-db
    (let [app (start) granted (role! app) stranger (role! app) name "payments-api-key"]
      (try
        (skilj/put-secret-value! app "vault" name (skilj/secret-value "sk_live_123"))
        (skilj/grant-secret-access! app "vault" name granted)
        (is (= :secret-access-not-granted (error-of #(fetch app name stranger))))
        (is (= :secret-access-not-granted (error-of #(fetch app "no-such-secret" stranger))))
        (testing "the refusal names the secret, as skilj's does"
          (is (= "this caller is not granted read access to secret \"payments-api-key\""
                 (try (fetch app name stranger) (catch clojure.lang.ExceptionInfo e (ex-message e))))))
        (testing "a granted Role reads it, and a grant for one secret reads no other"
          (is (= "sk_live_123" (fetch app name granted)))
          (skilj/put-secret-value! app "vault" "other" (skilj/secret-value "x"))
          (is (= :secret-access-not-granted (error-of #(fetch app "other" granted)))))
        (testing "a granted Role is told when there is nothing to read"
          (skilj/grant-secret-access! app "vault" "never-stored" granted)
          (is (= :secret-not-active (error-of #(fetch app "never-stored" granted)))))
        (finally (skilj/stop! app))))))

(deftest revoking-shreds-and-ends-the-active-version
  (when-db
    (let [app (start) role (role! app) name "expired-oauth-token"]
      (try
        (skilj/put-secret-value! app "vault" name (skilj/secret-value "to-be-revoked"))
        (skilj/grant-secret-access! app "vault" name role)
        (let [revoked (skilj/revoke-secret! app "vault" name)]
          (is (= [1 :revoked] [(:version revoked) (:status revoked)]))
          (is (instance? Instant (:revoked-at revoked))))
        (is (nil? (skilj/active-secret app "vault" name)))
        (is (= {:status "destroyed" :wrapped_key nil} (version-key app name 1)))
        (is (= :secret-not-active (error-of #(fetch app name role))))
        (is (= :secret-not-active (error-of #(skilj/revoke-secret! app "vault" name))))
        (testing "putting it again starts the next version"
          (is (= 2 (:version (skilj/put-secret-value! app "vault" name (skilj/secret-value "fresh")))))
          (is (= "fresh" (fetch app name role))))
        (finally (skilj/stop! app))))))

(deftest metadata-never-carries-the-value
  (when-db
    (let [app (start) name "stripe-secret"]
      (try
        (skilj/put-secret-value! app "vault" name (skilj/secret-value "super-secret-plaintext-value"))
        (skilj/put-secret-value! app "vault" "another" (skilj/secret-value "another-plaintext"))
        (let [listed (skilj/active-secrets app "vault")]
          (is (= [["another" 1] [name 1]] (mapv (juxt :name :version) listed)))
          (is (not (str/includes? (pr-str listed) "plaintext"))))
        (is (not (str/includes? (pr-str (skilj/active-secret app "vault" name)) "plaintext")))
        (testing "an unknown bounded context has none"
          (is (= [] (skilj/active-secrets app "nowhere")))
          (is (nil? (skilj/active-secret app "nowhere" name))))
        (finally (skilj/stop! app))))))

(deftest a-fetch-records-a-last-read-summary
  (when-db
    (let [app (start) role (role! app) name "audit-me"]
      (try
        (skilj/put-secret-value! app "vault" name (skilj/secret-value "value"))
        (skilj/grant-secret-access! app "vault" name role)
        (is (nil? (:last-read-by (skilj/active-secret app "vault" name))))
        (fetch app name role)
        (let [after (skilj/active-secret app "vault" name)]
          (is (= role (:last-read-by after)))
          (is (instance? Instant (:last-read-at after))))
        (is (zero? (:n (db/query-one (:ds app) ["SELECT count(*) AS n FROM bc_vault.events"])))
            "no event per fetch")
        (finally (skilj/stop! app))))))

(deftest a-value-is-ciphertext-at-rest
  (when-db
    (let [app (start) name "at-rest"]
      (try
        (skilj/put-secret-value! app "vault" name (skilj/secret-value "plaintext-in-the-clear"))
        (let [dump (pr-str (db/query (:ds app) ["SELECT * FROM bc_vault.secret_versions"]))]
          (is (not (str/includes? dump "plaintext-in-the-clear"))))
        (testing "sealed as skilj's encrypt_leaf seals, under the version's data key"
          (let [ks (:key-service app)
                ct (:ciphertext (db/query-one (:ds app) ["SELECT ciphertext FROM bc_vault.secret_versions"]))]
            (is (= "plaintext-in-the-clear"
                   (enc/decrypt-leaf (enc/active-data-key ks (:ds app) "vault" "secret" "at-rest#1") ct)))))
        (finally (skilj/stop! app))))))

(deftest an-expiry-is-stored-and-advisory
  (when-db
    (let [app (start) role (role! app) name "short-lived"
          expires (.truncatedTo (.minusSeconds (Instant/now) 60) java.time.temporal.ChronoUnit/MICROS)]
      (try
        (let [v (skilj/put-secret-value! app "vault" name (skilj/secret-value "expired-already") {:expires-at expires})]
          (is (= expires (:expires-at v)))
          (is (skilj/secret-needs-refresh? v (Instant/now) Duration/ZERO)))
        (skilj/grant-secret-access! app "vault" name role)
        (is (= "expired-already" (fetch app name role)) "an expired version is still fetched")
        (finally (skilj/stop! app))))))

(deftest grants-are-revoked-per-role-and-idempotently
  (when-db
    (let [app (start) role (role! app) other (role! app) name "shared"]
      (try
        (skilj/put-secret-value! app "vault" name (skilj/secret-value "v"))
        (let [grant (skilj/grant-secret-access! app "vault" name role)]
          (is (= {:bounded-context "vault" :name name :grantee-role-id role :status :active :revoked-at nil}
                 (dissoc grant :id :created-at)))
          (is (re-matches #"[0-9a-f]{32}" (:id grant))))
        (skilj/grant-secret-access! app "vault" name role)
        (skilj/grant-secret-access! app "vault" name other)
        (is (= 2 (count (secrets/active-secret-grants app "vault" role))))
        (is (= 2 (skilj/revoke-secret-access! app "vault" name role)))
        (is (= 0 (skilj/revoke-secret-access! app "vault" name role)))
        (is (= :secret-access-not-granted (error-of #(fetch app name role))))
        (is (= "v" (fetch app name other)))
        (is (= :secret-grantee-invalid (error-of #(skilj/grant-secret-access! app "vault" name ""))))
        (is (= :secret-name-invalid (error-of #(skilj/grant-secret-access! app "vault" "bad name" role))))
        (is (= :unknown-bounded-context (error-of #(skilj/grant-secret-access! app "nowhere" name role))))
        (finally (skilj/stop! app))))))

(deftest refusals-before-anything-is-stored
  (when-db
    (let [app (start)]
      (try
        (is (= :secret-name-invalid (error-of #(skilj/put-secret-value! app "vault" "a#1" (skilj/secret-value "v")))))
        (is (= "a secret name must be 1-256 characters of ASCII letters, digits, '_', '.' or '-'"
               (try (skilj/put-secret-value! app "vault" "" (skilj/secret-value "v"))
                    (catch clojure.lang.ExceptionInfo e (ex-message e)))))
        (is (= :unknown-bounded-context (error-of #(skilj/put-secret-value! app "nowhere" "n" (skilj/secret-value "v")))))
        (is (thrown? IllegalArgumentException (skilj/put-secret-value! app "vault" "n" "a plain string")))
        (is (= [] (db/query (:ds app) ["SELECT 1 FROM bc_vault.secret_versions"])))
        (finally (skilj/stop! app)))
      (let [keyless (start :key-provider nil)]
        (try
          (is (= :encryption-master-key-not-configured
                 (error-of #(skilj/put-secret-value! keyless "vault" "n" (skilj/secret-value "v")))))
          (finally (skilj/stop! keyless)))))))

(deftest the-secret-namespace-is-out-of-reach-of-erasure
  (when-db
    (let [app (start) role (role! app) name "oauth"]
      (try
        (skilj/put-secret-value! app "vault" name (skilj/secret-value "kept"))
        (skilj/grant-secret-access! app "vault" name role)
        (is (some? (error-of #(skilj/forget-subject! app "vault" "secret" "oauth#1"))))
        (is (= "active" (:status (version-key app name 1))))
        (is (= "kept" (fetch app name role)))
        (finally (skilj/stop! app))))))

(deftest changes-of-one-secret-serialize-on-skiljs-lock
  (when-db
    (let [app (start) role (role! app) name "contended"]
      (try
        (testing "a put waits for the advisory lock skilj takes"
          (let [held (promise) release (promise)
                holder (future (jdbc/with-transaction [tx (:ds app)]
                                 (secrets/lock-secret! tx "vault" name)
                                 (deliver held true)
                                 @release))
                _ @held
                put (future (skilj/put-secret-value! app "vault" name (skilj/secret-value "after")))]
            (Thread/sleep 500)
            (is (not (realized? put)))
            (deliver release true)
            @holder
            (is (= 1 (:version (deref put 10000 nil))))))
        (testing "concurrent rotations each get a version of their own, one left active"
          (let [puts (mapv #(future (skilj/put-secret-value! app "vault" name (skilj/secret-value (str "v" %))))
                           (range 8))]
            (is (= (set (range 2 10)) (set (map (comp :version deref) puts))))
            (is (= {"active" 1 "rotated" 8}
                   (into {} (map (juxt :status :n))
                         (db/query (:ds app) ["SELECT status, count(*) AS n FROM bc_vault.secret_versions GROUP BY status"]))))
            (is (= {"active" 1 "destroyed" 8}
                   (into {} (map (juxt :status :n))
                         (db/query (:ds app) ["SELECT status, count(*) AS n FROM bc_vault.encryption_keys
                                               WHERE subject_key = 'secret' GROUP BY status"]))))
            (skilj/grant-secret-access! app "vault" name role)
            (is (= (str "v" (some #(when (= 9 (:version @(nth puts %))) %) (range 8)))
                   (fetch app name role)))))
        (finally (skilj/stop! app))))))

(deftest a-stale-revoke-of-a-recreated-context-is-refused
  (when-db
    (let [app (start) name "card-api"]
      (try
        (skilj/put-secret-value! app "vault" name (skilj/secret-value "t0ken"))
        (let [held (promise) release (promise)
              holder (future (jdbc/with-transaction [tx (:ds app)]
                               (db/query-one tx ["SELECT name FROM bounded_contexts WHERE name = 'vault' FOR UPDATE"])
                               (deliver held true)
                               @release
                               (db/execute! tx ["UPDATE bounded_contexts SET generation = gen_random_uuid() WHERE name = 'vault'"])))
              _ @held
              revoke (future (error-of #(skilj/revoke-secret! app "vault" name)))]
          (Thread/sleep 500)
          (is (not (realized? revoke)) "the revoke waits on the bounded context's row")
          (deliver release true)
          @holder
          (is (= :bounded-context-changed (deref revoke 10000 nil))))
        (testing "the secret survives the refused revoke"
          (is (= :active (:status (skilj/active-secret app "vault" name))))
          (is (= "active" (:status (version-key app name 1)))))
        (finally (skilj/stop! app))))))
