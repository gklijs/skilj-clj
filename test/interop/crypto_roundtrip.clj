(ns interop.crypto-roundtrip
  "Checks skilj-clj's encryption against skilj-core's own code, both ways,
  through scripts/crypto-probe: Clojure writes the key file and protects
  payloads that Rust reveals, and Rust protects payloads that Clojure
  reveals. Run by scripts/encryption-interop.sh.

    clojure -M:test -m interop.crypto-roundtrip <crypto-probe binary> <scratch dir> [<database url> [<database url for Vault>]]

  Blind tags too: the hashes and key fingerprints, and with a database the
  blind_tags rows, their rotation and their erasure, each side after the other.

  With a database, also checks the keys themselves: a data key Clojure
  provisions is the one Rust finds for the subject, and the other way round;
  and data keys from before key providers, read with the legacy master key
  and rewrapped by either side. And secrets: each side fetches what the
  other stored, granted, rotated and revoked.

  With a second database and VAULT_ADDR and VAULT_TOKEN set (a Transit
  engine at `transit` with a key `skilj`), the Vault Transit provider too:
  each side reads the data keys the other wrapped, rotated, rewrapped, moved
  and retired there.

  With SKILJ_INTEROP_S3_BUCKET and the AWS_* variables set, the blobs again
  in that bucket: skilj-blob-s3's S3BlobStore on the Rust side, skilj.s3 on
  this one."
  (:require [clojure.java.shell :as sh]
            [skilj.core :as skilj]
            [clojure.string :as str]
            [skilj.blind :as blind]
            [skilj.errors :as errors]
            [skilj.secrets :as secrets]
            [next.jdbc]
            [skilj.encryption :as enc]
            [skilj.blobs]
            [skilj.db]
            [skilj.s3 :as s3]
            [skilj.json :as json]))

(def ^:private fields
  [{:field "ssn" :subject-key "customer" :subject-field "customer_id"}
   {:field "address.street" :subject-key "customer" :subject-field "customer_id"}
   {:field "note" :subject-key "agent" :subject-field "agent.id"}])

(def ^:private payloads
  [{"customer_id" "c-1" "ssn" "123-45-6789" "address" {"street" "Main 1" "city" "Utrecht"}
    "note" "kept" "agent" {"id" 42}}
   {"customer_id" 7 "ssn" "ünïcödé ✓" "address" {"city" "x"}}
   {"customer_id" "c-2" "ssn" nil}
   {"customer_id" "c-3"}])

(defn- expected
  "What revealing a protected payload gives: each sensitive value as the
  text that was encrypted (a null becomes \"null\"), as skilj reveals it."
  [payload]
  (let [keys (into {} (map (fn [s] [s {:id s :data-key (enc/random-bytes 32)}])) (enc/subjects fields payload))
        protected (:payload (enc/protect fields payload keys))]
    (enc/reveal fields protected (fn [k v] (:data-key (get keys [k v]))))))

(def ^:private ^:dynamic *probe-env*
  "Variables the probe gets besides this process's own."
  nil)

(defn- probe [binary & args]
  (let [{:keys [exit out err]} (apply sh/sh binary (concat args (when *probe-env* [:env (merge (into {} (System/getenv)) *probe-env*)])))]
    (when-not (zero? exit) (throw (ex-info err {:args args})))
    (str/trim out)))

(defn -main [binary dir & [url vault-url]]
  (let [key-file (str dir "/master.json")
        provider (enc/key-file-provider key-file)
        fields-json (json/write-str (enc/->json fields))
        failures (atom 0)
        check (fn [what expected actual]
                (let [same? (= expected actual)]
                  (println (if same? "  same " "  DIFF ") what)
                  (when-not same?
                    (swap! failures inc)
                    (println "    expected:" (pr-str expected))
                    (println "    actual:  " (pr-str actual)))))]
    (doseq [[i payload] (map-indexed vector payloads)]
      (let [subjects (enc/subjects fields payload)
            keys (into {} (map (fn [s] [s {:id (str/join "/" s) :data-key (enc/random-bytes 32)}])) subjects)
            {:keys [payload] :as protected} (enc/protect fields payload keys)
            wraps (into {} (map (fn [[[k v] {:keys [data-key]}]]
                                  (let [w ((:wrap provider) data-key)]
                                    [(str k "/" v) {"version" (:version w) "wrapped" (apply str (map #(format "%02x" (bit-and % 0xff)) (:ciphertext w)))}])))
                        keys)]
        (check (str "payload " i ": Rust reveals what Clojure protected")
               (expected (nth payloads i))
               (json/read-str (probe binary key-file "decrypt" fields-json (json/write-str payload) (json/write-str wraps)))))
      (let [{:strs [payload keys]} (json/read-str (probe binary key-file "encrypt" fields-json (json/write-str payload)))
            data-keys (into {} (map (fn [[subject {:strs [version wrapped]}]]
                                      [subject ((:unwrap provider)
                                                {:version version
                                                 :ciphertext (byte-array (map #(unchecked-byte (Integer/parseInt (apply str %) 16))
                                                                              (partition 2 wrapped)))})]))
                            keys)
            revealed (enc/reveal fields (json/read-str payload) (fn [k v] (get data-keys (str k "/" v))))]
        (check (str "payload " i ": Clojure reveals what Rust protected") (expected (nth payloads i)) revealed)))
    (let [roots ["0101010101010101010101010101010101010101010101010101010101010101"
                 "0202020202020202020202020202020202020202020202020202020202020202"
                 "0303030303030303030303030303030303030303030303030303030303030303"]
          values ["Alice@Example.com " "  JOSE\u0301@EX\u00c4MPLE.DE  " "\u00a0nbsp\u0085@x.y\u3000"
                  "\u001cfs@x.y" "\u00df\u0130\u03a3\u03a3" "  \u00dftrasse\t\u0130stanbul  " "nl91 abna 0417 1643 00" ""]]
      (doseq [[norm f] [["email" blind/email] ["compact" blind/compact-uppercase]]
              n [1 2 3]
              :let [ks (take n roots)
                    g (dec n)
                    idx (blind/index ks {["crm" "email"] {:normalize f}} nil)]]
        (blind/observe-generation! idx "crm" "email" g)
        (check (str "blind tags (" norm ", generation " g ") and the key fingerprint as skilj-core derives them")
               (str/split-lines (apply probe binary "blind" (str/join "," ks) "crm" "email" norm (str g) values))
               (conj (mapv #(blind/blind idx "crm" "email" %) values) (blind/fingerprint idx "crm" "email" g))))
      (let [idx (blind/index (take 2 roots) {["crm" "email"] {:normalize blind/email}} nil)
            g0 (do (blind/observe-generation! idx "crm" "email" 0) (blind/blind idx "crm" "email" "a@b.c"))]
        (blind/observe-generation! idx "crm" "email" 1)
        (check "a wrapped tag is the next generation's" (blind/blind idx "crm" "email" "a@b.c")
               (blind/wrap idx "crm" "email" 1 g0))))
    (when url
      (let [app (skilj/start! {:database-url url :background? false :key-provider provider
                               :contexts {"vault" {:event-types [{:name "Noted" :schema {"type" "object"}}]}
                                          "safe" {:event-types [{:name "Noted" :schema {"type" "object"}}]}}})
            ks (:key-service app)
            ds (:ds app)]
        (try
          (let [clj-key (:data-key (enc/provision! ks ds "vault" "customer" "from-clojure"))]
            (check "Rust finds the key Clojure provisioned"
                   "secret 1"
                   (probe binary key-file "db-decrypt" url "vault" "customer" "from-clojure"
                          (enc/encrypt-leaf clj-key "secret 1")))
            (check "Clojure finds the key Rust provisioned"
                   "secret 2"
                   (let [ct (probe binary key-file "db-encrypt" url "vault" "customer" "from-rust" "secret 2")]
                     (enc/decrypt-leaf (enc/active-data-key ks ds "vault" "customer" "from-rust") ct)))
            (check "one key per subject, whoever provisioned it"
                   [1 1]
                   (mapv :n (skilj.db/query ds ["SELECT count(*) AS n FROM bc_vault.encryption_keys GROUP BY subject_value
                                                 ORDER BY subject_value"]))))
          ;; Master key rotation and assignment, each side after the other.
          ((requiring-resolve 'skilj.access/ensure-admin!) ds)
          (let [row (fn [ctx subject] (first (skilj.db/query ds [(str "SELECT key_provider, master_key_version FROM bc_" ctx
                                                                       ".encryption_keys WHERE subject_value = ?") subject])))
                trail (fn [kind] (mapv #(dissoc (json/read-str (:payload %)) "actor_role_id")
                                       (skilj.db/query ds ["SELECT payload FROM bc_admin.events WHERE event_type_name = ? ORDER BY sequence" kind])))
                rust-rotated (probe binary key-file "db-rotate" url)
                _ (enc/provision! ks ds "vault" "customer" "after-rust-rotation")
                clj-rotated ((requiring-resolve 'skilj.master-keys/rotate!) ds provider nil {})
                rust-key (probe binary key-file "db-encrypt" url "vault" "customer" "after-clojure-rotation" "secret 3")]
            (check "Rust rotates the default key" "2" rust-rotated)
            (check "Clojure wraps new keys under Rust's version" {:key_provider "file" :master_key_version 2}
                   (row "vault" "after-rust-rotation"))
            (check "Rust reads a key Clojure wrapped under the new version" "secret 4"
                   (probe binary key-file "db-decrypt" url "vault" "customer" "after-rust-rotation"
                          (enc/encrypt-leaf (enc/active-data-key ks ds "vault" "customer" "after-rust-rotation") "secret 4")))
            (check "Clojure rotates after it" 3 clj-rotated)
            (check "Rust wraps new keys under Clojure's version" {:key_provider "file" :master_key_version 3}
                   (row "vault" "after-clojure-rotation"))
            (check "Clojure reads it" "secret 3"
                   (enc/decrypt-leaf (enc/active-data-key ks ds "vault" "customer" "after-clojure-rotation") rust-key))
            (check "both rotations recorded alike, after Clojure's startup adopted the key"
                   [{"provider" "file" "version" 1 "previous_version" nil "reason" "adopted" "retire_immediately" false}
                    {"provider" "file" "version" 2 "previous_version" 1 "reason" "requested" "retire_immediately" false}
                    {"provider" "file" "version" 3 "previous_version" 2 "reason" "requested" "retire_immediately" false}]
                   (trail "EncryptionMasterKeyRotated"))
            (check "the key's state" {:provider "file" :version 3 :rewrapped_at nil :retired_below 1}
                   (select-keys (first (skilj.db/query ds ["SELECT * FROM encryption_master_keys WHERE provider = 'file'"]))
                                [:provider :version :rewrapped_at :retired_below]))
            (let [st ((requiring-resolve 'skilj.master-keys/assign!) ds ks "vault" "tenant" true nil)
                  rust-ct (probe binary key-file "db-encrypt" url "vault" "customer" "in-tenant" "secret 5")
                  rust-assigned (probe binary key-file "db-assign" url "safe" "other")
                  _ (enc/provision! ks ds "safe" "customer" "in-other")]
              (check "Clojure assigns a context its own key" "file:tenant" (:provider st))
              (check "Rust wraps that context's keys with it" {:key_provider "file:tenant" :master_key_version 1}
                     (row "vault" "in-tenant"))
              (check "Clojure reads them" "secret 5"
                     (enc/decrypt-leaf (enc/active-data-key ks ds "vault" "customer" "in-tenant") rust-ct))
              (check "Rust assigns another context its own key" "file:other" rust-assigned)
              (check "Clojure wraps that context's keys with it" {:key_provider "file:other" :master_key_version 1}
                     (row "safe" "in-other"))
              (check "Rust reads them" "secret 6"
                     (probe binary key-file "db-decrypt" url "safe" "customer" "in-other"
                            (enc/encrypt-leaf (enc/active-data-key ks ds "safe" "customer" "in-other") "secret 6")))
              (check "both assignments recorded alike"
                     [{"provider" "file:tenant" "bounded_context" "vault" "previous_provider" "file" "created" true}
                      {"provider" "file:other" "bounded_context" "safe" "previous_provider" "file" "created" true}]
                     (trail "EncryptionKeyAssigned"))
              ;; The background lifecycle, each side after the other: rewraps,
              ;; their shared lock and retirement.
              (let [tick! (requiring-resolve 'skilj.master-keys/tick!)
                    rotate! (requiring-resolve 'skilj.master-keys/rotate!)
                    days (fn [n] (java.time.Duration/ofDays n))
                    clj-key (enc/active-data-key ks ds "vault" "customer" "from-clojure")
                    vault-rows #(skilj.db/query ds ["SELECT key_provider, master_key_version, count(*) AS n
                                                     FROM bc_vault.encryption_keys WHERE status = 'active'
                                                     GROUP BY 1, 2 ORDER BY 1, 2"])
                    same-key? #(java.util.Arrays/equals ^bytes clj-key
                                                        ^bytes (enc/active-data-key ks ds "vault" "customer" "from-clojure"))]
                (check "Rust's rewrap waits while Clojure holds the rewrap lock" "held"
                       (with-open [conn (.getConnection ^javax.sql.DataSource ds)]
                         (skilj.db/query-one conn ["SELECT pg_advisory_lock(hashtext('skilj_rewrap:file:tenant:vault'))"])
                         (try (probe binary key-file "db-rewrap" url "vault")
                              ;; A session lock outlives the pooled connection's checkout.
                              (finally (skilj.db/query-one conn ["SELECT pg_advisory_unlock(hashtext('skilj_rewrap:file:tenant:vault'))"])))))
                (check "Rust moves the context's data keys to its key" "4 0" (probe binary key-file "db-rewrap" url "vault"))
                (check "all under it" [{:key_provider "file:tenant" :master_key_version 1 :n 5}] (vault-rows))
                (check "Clojure reads the data keys Rust rewrapped" true (same-key?))
                (rotate! ds (enc/provider-for ks "tenant") "tenant" {:bounded-context "vault"})
                (tick! ds ks {:retire-after (days 1)})
                (check "Clojure rewraps them to the key's new version" [{:key_provider "file:tenant" :master_key_version 2 :n 5}]
                       (vault-rows))
                (check "Rust reads the data keys Clojure rewrapped" "secret 7"
                       (probe binary key-file "db-decrypt" url "vault" "customer" "from-clojure"
                              (enc/encrypt-leaf clj-key "secret 7")))
                (check "Rust retires the version Clojure rewrapped from" "true" (probe binary key-file "db-retire" url "tenant"))
                (check "Clojure still reads the context's data keys" true (do (enc/clear-cache! ks) (same-key?)))
                (tick! ds ks {:retire-after java.time.Duration/ZERO})
                (check "Clojure retires the default key's old versions, nothing being left under them" 3
                       (:retired_below (first (skilj.db/query ds ["SELECT retired_below FROM encryption_master_keys
                                                                    WHERE provider = 'file'"]))))
                (check "Rust still provisions, and Clojure reads, after the retirements" "secret 8"
                       (let [ct (probe binary key-file "db-encrypt" url "vault" "customer" "after-retirement" "secret 8")]
                         (enc/decrypt-leaf (enc/active-data-key ks ds "vault" "customer" "after-retirement") ct)))
                (check "both rewraps recorded alike"
                       [{"provider" "file:tenant" "version" 1 "bounded_context" "vault" "rewrapped" 4 "unreadable" 0
                         "retiring_provider" nil}
                        {"provider" "file:tenant" "version" 2 "bounded_context" "vault" "rewrapped" 5 "unreadable" 0
                         "retiring_provider" nil}]
                       (trail "EncryptionDataKeysRewrapped"))
                (check "both retirements recorded alike"
                       [{"provider" "file:tenant" "below_version" 2} {"provider" "file" "below_version" 3}]
                       (trail "EncryptionMasterKeyRetired")))))
          ;; Secrets (docs/architecture.md §211), each side after the other,
          ;; in the context with a key of its own: each fetches what the
          ;; other stored, granted, rotated or revoked, and Rust's change of
          ;; a secret waits for the lock Clojure holds on it.
          (let [role! (fn [n] (:id (skilj.db/query-one ds ["INSERT INTO roles (id, external_subject, name, superadmin, status,
                                                            created_at) VALUES (?, ?, ?, false, 'active', now()) RETURNING id"
                                                           (str "probe-" n) (str "probe-" n) n])))
                rust-role (role! "rust-adapter")
                clj-role (role! "clojure-adapter")
                rust (fn [& args] (apply probe binary key-file (first args) url "safe" (rest args)))
                clj-fetch (fn [name role]
                            (try (with-open [v (secrets/fetch-secret-value! app "safe" name role)] (secrets/expose v))
                                 (catch clojure.lang.ExceptionInfo e (str "error: " (errors/code-string (:skilj/error (ex-data e)))))))
                micros (fn [^java.time.Instant t] (when t (+ (* (.getEpochSecond t) 1000000) (quot (.getNano t) 1000))))
                clj-list (fn [] (mapv (fn [s] {"name" (:name s) "version" (:version s) "status" (name (:status s))
                                               "expires_at" (micros (:expires-at s)) "last_read_at" (micros (:last-read-at s))
                                               "last_read_by" (:last-read-by s)})
                                      (secrets/active-secrets app "safe")))
                key-status (fn [name version]
                             (:status (skilj.db/query-one ds ["SELECT status FROM bc_safe.encryption_keys
                                                               WHERE subject_key = 'secret' AND subject_value = ?"
                                                              (secrets/subject-value name version)])))
                in-an-hour (.truncatedTo (.plusSeconds (java.time.Instant/now) 3600) java.time.temporal.ChronoUnit/MICROS)
                in-a-day (.truncatedTo (.plusSeconds (java.time.Instant/now) 86400) java.time.temporal.ChronoUnit/MICROS)]
            (check "Rust stores a secret" "1" (rust "db-secret-put" "from-rust" "rust-value-1" (str (micros in-a-day))))
            (rust "db-secret-grant" "from-rust" clj-role)
            (check "Clojure fetches it, through the grant Rust made" "rust-value-1" (clj-fetch "from-rust" clj-role))
            (check "Clojure stores a secret" 1
                   (:version (secrets/put-secret-value! app "safe" "from-clojure" (secrets/secret-value "clj-value-1")
                                                        {:expires-at in-an-hour})))
            (secrets/grant-secret-access! app "safe" "from-clojure" rust-role)
            (check "Rust fetches it, through the grant Clojure made" "clj-value-1" (rust "db-secret-fetch" "from-clojure" rust-role))
            (check "neither fetches for a Role without a grant"
                   ["error: secret_access_not_granted" "error: secret_access_not_granted"]
                   [(rust "db-secret-fetch" "from-rust" rust-role) (clj-fetch "from-clojure" clj-role)])
            (check "both list the same metadata, each fetch recorded as the last read"
                   (json/read-str (rust "db-secret-list")) (clj-list))
            (check "the listing as Rust gives it"
                   [["from-clojure" 1 "active" (micros in-an-hour) rust-role false]
                    ["from-rust" 1 "active" (micros in-a-day) clj-role false]]
                   (mapv (fn [{:strs [name version status expires_at last_read_by last_read_at]}]
                           [name version status expires_at last_read_by (nil? last_read_at)])
                         (json/read-str (rust "db-secret-list"))))
            (check "Clojure rotates the secret Rust stored" 2
                   (:version (secrets/put-secret-value! app "safe" "from-rust" (secrets/secret-value "clj-value-2"))))
            (check "Rust stores the next version of the secret Clojure stored" "2"
                   (rust "db-secret-put" "from-clojure" "rust-value-2"))
            (check "each destroyed the key of the version the other stored" ["destroyed" "destroyed" "active" "active"]
                   [(key-status "from-rust" 1) (key-status "from-clojure" 1) (key-status "from-rust" 2) (key-status "from-clojure" 2)])
            (secrets/grant-secret-access! app "safe" "from-rust" rust-role)
            (rust "db-secret-grant" "from-clojure" clj-role)
            (check "each fetches the version the other stored"
                   ["clj-value-2" "rust-value-2"]
                   [(rust "db-secret-fetch" "from-rust" rust-role) (clj-fetch "from-clojure" clj-role)])
            (check "both list the rotated versions alike" (json/read-str (rust "db-secret-list")) (clj-list))
            (let [held (promise) release (promise)
                  holder (future (next.jdbc/with-transaction [tx ds]
                                   (secrets/lock-secret! tx "safe" "from-rust")
                                   (deliver held true)
                                   @release))
                  _ @held
                  put (future (rust "db-secret-put" "from-rust" "rust-value-3"))]
              (Thread/sleep 1000)
              (check "Rust's change of a secret waits while Clojure holds its lock" false (realized? put))
              (deliver release true)
              @holder
              (check "and goes on once it is released" "3" (deref put 30000 :timed-out)))
            (check "Clojure fetches the version Rust stored after the lock" "rust-value-3" (clj-fetch "from-rust" clj-role))
            (check "Rust revokes the secret Clojure stored" "2" (rust "db-secret-revoke" "from-clojure"))
            (check "Clojure finds nothing to fetch" "error: secret_not_active" (clj-fetch "from-clojure" clj-role))
            (check "Clojure revokes the secret Rust stored" 3 (:version (secrets/revoke-secret! app "safe" "from-rust")))
            (check "Rust finds nothing to fetch, nor to revoke"
                   ["error: secret_not_active" "error: secret_not_active"]
                   [(rust "db-secret-fetch" "from-rust" rust-role) (rust "db-secret-revoke" "from-rust")])
            (check "both keys destroyed, and neither lists anything" [["destroyed" "destroyed"] [] []]
                   [[(key-status "from-rust" 3) (key-status "from-clojure" 2)] (json/read-str (rust "db-secret-list")) (clj-list)]))
          (finally (skilj/stop! app)))))
    (when url
      ;; Blobs in one database: each side reads what the other uploaded,
      ;; plain and sealed in frames for a subject, and an erasure on one
      ;; side ends the other's reads. Kept in Postgres, and with
      ;; SKILJ_INTEROP_S3_BUCKET (and the AWS_* variables) in that bucket too (skilj-blob-s3's
      ;; S3BlobStore on the Rust side, skilj.s3 on this one).
      (doseq [[context store-of what-store]
              (cond-> [["files" (constantly nil) "in Postgres"]]
                (System/getenv "SKILJ_INTEROP_S3_BUCKET")
                (conj ["s3files" (fn [] (s3/s3-blob-store-from-env (System/getenv "SKILJ_INTEROP_S3_BUCKET") "interop"))
                       "in S3"]))]
        (binding [*probe-env* (when (= "s3files" context)
                                {"SKILJ_PROBE_S3_BUCKET" (System/getenv "SKILJ_INTEROP_S3_BUCKET")
                                 "SKILJ_PROBE_S3_PREFIX" "interop"})]
          (let [store (store-of)
                app (skilj/start! (cond-> {:database-url url :background? false :key-provider provider
                                           :contexts {context {:event-types [{:name "Noted" :schema {"type" "object"}}]}}}
                                    store (assoc :blob-store store)))
                ds (:ds app)
                schema (str "bc_" context)
                hex (fn [^bytes b] (apply str (map #(format "%02x" (bit-and % 0xff)) b)))
                clj-read (fn [id] (when-let [{:keys [stream]} (skilj/read-blob app context id)]
                                    (with-open [^java.io.InputStream s stream] (hex (.readAllBytes s)))))
                rust-read (fn [id] (probe binary key-file "db-blob-read" url context id))
                ;; Past the 10 MiB part size too, in S3, for a multipart upload.
                sizes (cond-> [0 5 65536 65537 140000] store (conj (+ (* 10 1024 1024) 7)))
                stored-size (fn [id]
                              (if store
                                (when-let [{:keys [storage_key]} (first (skilj.db/query ds [(str "SELECT storage_key FROM " schema ".blobs WHERE id = ?") id]))]
                                  (with-open [^java.io.InputStream in (skilj.blobs/open-bytes store context storage_key)]
                                    (alength (.readAllBytes in))))
                                (:stored (first (skilj.db/query ds [(str "SELECT octet_length(b.bytes) AS stored FROM " schema ".blobs x JOIN "
                                                                         schema ".blob_bytes b ON b.storage_key = x.storage_key WHERE x.id = ?") id])))))
                row (fn [id]
                      (assoc (first (skilj.db/query ds [(str "SELECT size, media_type, state, subject_key, subject_value,
                                                              storage_key = ? AS storage_key_as_named FROM " schema ".blobs WHERE id = ?")
                                                        (if store (str (:prefix store) (when (seq (:prefix store)) "/") context "/" id) id)
                                                        id]))
                             :stored (stored-size id)))]
            (try
              (doseq [n sizes, subject [nil "c1"]]
                (let [data (byte-array (map #(unchecked-byte (* 7 %)) (range n)))
                      what (str n " bytes" (when subject " for a subject") ", " what-store)
                      clj-ref (skilj/upload-blob! app context "application/octet-stream" data
                                                  (if subject {:subject-key "customer" :subject-value subject} {}))
                      file (str dir "/blob.bin")
                      _ (with-open [o (java.io.FileOutputStream. file)] (.write o data))
                      rust-ref (json/read-str (probe binary key-file "db-blob-upload" url context
                                                     (if subject "customer" "-") (or subject "-") file))]
                  (check (str "Rust reads the blob Clojure uploaded, " what) (hex data) (rust-read (get clj-ref "$blob")))
                  (check (str "Clojure reads the blob Rust uploaded, " what) (hex data) (clj-read (get rust-ref "$blob")))
                  (check (str "both store the reference alike, " what)
                         (dissoc rust-ref "$blob" "sha256") (dissoc (into {} clj-ref) "$blob" "sha256"))
                  (check (str "the rows and the stored bytes alike, " what)
                         (row (get rust-ref "$blob")) (row (get clj-ref "$blob")))))
              (check (str "one key for the subject, whoever provisioned it, " what-store) [1]
                     (mapv :n (skilj.db/query ds [(str "SELECT count(*) AS n FROM " schema ".encryption_keys GROUP BY subject_value")])))
              (let [sealed (get (json/read-str (probe binary key-file "db-blob-upload" url context "customer" "c1"
                                                        (do (spit (str dir "/blob.bin") "x") (str dir "/blob.bin")))) "$blob")]
                (skilj/forget-subject! app context "customer" "c1")
                (check (str "Rust reads nothing of a subject Clojure forgot, " what-store) "none" (rust-read sealed))
                (check (str "nor does Clojure, " what-store) nil (clj-read sealed)))
              (finally (skilj/stop! app)))))))
    (when url
      ;; Blind tags in one database: what each side registers, rotates and
      ;; erases, the other accepts and reads alike.
      (let [k0 (apply str (repeat 32 "01"))
            k1 (apply str (repeat 32 "02"))
            schema {"type" "object" "properties" {"customer" {"type" "string"} "email" {"type" "string"}}}
            mappings [{:key "customer" :field "customer"} {:key "email" :field "email" :blind true}]
            crm {:blind-tags [{:tag-key "email" :normalize blind/email :normalizer-version 1
                               :erasure {:subject-key "customer" :subject-tag "customer"}}]
                 :event-types [{:name "Registered" :schema schema :tag-mappings mappings}]
                 :command-types [{:name "Register" :schema schema :tag-mappings mappings
                                  :consistency-query [{:event-types ["Registered"] :tag-mappings [(second mappings)]}]
                                  :decide (fn [p matching _]
                                            (if (seq matching) (skilj/reject "taken" "taken")
                                                (skilj/accept (skilj/event "Registered" p))))}]}
            start (fn [contexts & {:as opts}]
                    (skilj/start! (merge {:database-url url :background? false :contexts contexts} opts)))
            tags (fn [app ctx] (mapv #(json/read-str (:tags %))
                                     (skilj.db/query (:ds app) [(str "SELECT tags::text AS tags FROM bc_" ctx ".events ORDER BY sequence")])))
            idx (fn [ctx ks] (doto (blind/index ks {[ctx "email"] {:normalize blind/email}} nil)
                               (blind/observe-generation! ctx "email" (dec (count ks)))))]
        ;; Rust registers the blind tag of a context Clojure provisioned.
        (let [app (start {"members" {:event-types [{:name "Noted" :schema {"type" "object"}}]}})] (skilj/stop! app))
        (probe binary "db-blind-register" url k0 "members" "email" "email")
        (let [app (start {"crm" crm "members" crm} :blind-index-key k0)]
          (try
            (check "Clojure starts on the blind tag Rust registered, and records its own alike"
                   [{:normalizer_version 1 :key_generation 0 :erasure "{\"kind\": \"with_subject\", \"subject_key\": \"customer\", \"subject_tag\": \"customer\"}"}]
                   (distinct (map #(dissoc % :key_fingerprint)
                                  (concat (skilj.db/query (:ds app) ["SELECT normalizer_version, key_generation, key_fingerprint, erasure::text AS erasure FROM bc_crm.blind_tags"])
                                          (skilj.db/query (:ds app) ["SELECT normalizer_version, key_generation, key_fingerprint, erasure::text AS erasure FROM bc_members.blind_tags"])))))
            (doseq [[c e] [["c1" "alice@example.com"] ["c2" "bob@example.com"]]]
              (skilj/submit! app "crm" "Register" {:customer c :email e}))
            (finally (skilj/stop! app))))
        (check "Rust rotates the tags Clojure wrote" "true" (probe binary "db-blind-rotate" url (str k0 "," k1) "crm" "email" "email" "0"))
        (let [app (start {"crm" crm} :blind-index-key k1 :previous-blind-index-keys [k0])]
          (try
            (check "Clojure reads them at the new generation"
                   [[{"key" "customer" "value" "c1"} {"key" "email" "value" (blind/blind (idx "crm" [k0 k1]) "crm" "email" "alice@example.com")}]
                    [{"key" "customer" "value" "c2"} {"key" "email" "value" (blind/blind (idx "crm" [k0 k1]) "crm" "email" "bob@example.com")}]]
                   (tags app "crm"))
            (check "and still finds the address taken" :rejected
                   (:outcome (skilj/submit! app "crm" "Register" {:customer "c3" :email "ALICE@example.com"})))
            (check "Rust erases a subject's blind tags" "1" (probe binary "db-blind-forget" url "crm" "customer" "c1"))
            (check "the address is free for Clojure" :accepted
                   (:outcome (skilj/submit! app "crm" "Register" {:customer "c4" :email "alice@example.com"})))
            (finally (skilj/stop! app))))))
    (when url
      ;; Data keys from before key providers, wrapped by skilj-core's own
      ;; legacy wrap: each side reads them with the legacy master key,
      ;; rewraps a context's with the provider, and reads what the other
      ;; rewrapped without it.
      (let [legacy (apply str (repeat 32 "5a"))
            unhex (fn [^String h] (byte-array (map #(unchecked-byte (Integer/parseInt (apply str %) 16)) (partition 2 h))))
            with-legacy (fn [& args]
                          (let [{:keys [exit out err]} (apply sh/sh binary (concat args [:env (into {"SKILJ_PROBE_LEGACY_KEY" legacy}
                                                                                                    (System/getenv))]))]
                            (when-not (zero? exit) (throw (ex-info err {:args args})))
                            (str/trim out)))
            contexts {"heirloom" {:event-types [{:name "Noted" :schema {"type" "object"}}]}
                      "relic" {:event-types [{:name "Noted" :schema {"type" "object"}}]}}
            start (fn [& {:as opts}]
                    (skilj/start! (merge {:database-url url :background? false :key-provider provider :contexts contexts} opts)))
            _ (skilj/stop! (start))
            ds (skilj.db/datasource url)
            store-legacy! (fn [ctx subject plaintext]
                            (let [{:strs [wrapped nonce ciphertext]} (json/read-str (probe binary "legacy-wrap" legacy plaintext))]
                              (skilj.db/execute! ds [(str "INSERT INTO bc_" ctx ".encryption_keys (subject_key, subject_value, status,"
                                                          " created_at, wrapped_key, wrap_nonce) VALUES ('customer', ?, 'active', now(), ?, ?)")
                                                     subject (unhex wrapped) (unhex nonce)])
                              ciphertext))
            rows (fn [ctx] (vec (skilj.db/query ds [(str "SELECT key_provider, master_key_version, wrap_nonce IS NULL AS no_nonce FROM bc_"
                                                          ctx ".encryption_keys WHERE status = 'active'")])))
            old-1 (store-legacy! "heirloom" "a1" "old secret 1")
            old-2 (store-legacy! "relic" "b1" "old secret 2")]
        (try
          (check "Clojure refuses to start without the legacy master key" :encryption-legacy-master-key-required
                 (try (skilj/stop! (start)) nil (catch clojure.lang.ExceptionInfo e (:skilj/error (ex-data e)))))
          (check "Rust reads a legacy data key with it" "old secret 1"
                 (with-legacy key-file "db-decrypt" url "heirloom" "customer" "a1" old-1))
          (let [app (start :legacy-encryption-master-key legacy)
                ks (:key-service app)]
            (try
              (check "Clojure reads them with it" ["old secret 1" "old secret 2"]
                     [(enc/decrypt-leaf (enc/active-data-key ks ds "heirloom" "customer" "a1") old-1)
                      (enc/decrypt-leaf (enc/active-data-key ks ds "relic" "customer" "b1") old-2)])
              (check "Rust rewraps one context's with the provider" "1 0" (with-legacy key-file "db-rewrap" url "relic"))
              ;; As a first start with a key provider leaves the default key:
              ;; its rewrap pending.
              (skilj.db/execute! ds ["UPDATE encryption_master_keys SET rewrapped_at = NULL WHERE provider = 'file'"])
              (skilj/run-master-keys! app)
              (check "Clojure rewraps the other's" [(first (rows "relic"))] (rows "heirloom"))
              (check "both under the provider, with no nonce" "file" (:key_provider (first (rows "relic"))))
              (check "both rewraps recorded alike"
                     [{"bounded_context" "relic" "rewrapped" 1 "unreadable" 0 "retiring_provider" nil}
                      {"bounded_context" "heirloom" "rewrapped" 1 "unreadable" 0 "retiring_provider" nil}]
                     (->> (skilj.db/query ds ["SELECT payload FROM bc_admin.events WHERE event_type_name = 'EncryptionDataKeysRewrapped'
                                               ORDER BY sequence"])
                          (map #(dissoc (json/read-str (:payload %)) "provider" "version" "actor_role_id"))
                          (filter #(#{"heirloom" "relic"} (get % "bounded_context")))))
              (finally (skilj/stop! app))))
          (check "Rust reads the data key Clojure rewrapped, without the legacy master key" "old secret 1"
                 (probe binary key-file "db-decrypt" url "heirloom" "customer" "a1" old-1))
          (let [app (start)]
            (try
              (check "Clojure starts without it, and reads the one Rust rewrapped" "old secret 2"
                     (enc/decrypt-leaf (enc/active-data-key (:key-service app) ds "relic" "customer" "b1") old-2))
              (finally (skilj/stop! app))))
          (finally (skilj.db/close-datasource ds)))))
    (when (and vault-url (System/getenv "VAULT_ADDR"))
      ;; The Vault Transit provider, in a database of its own (one whose data
      ;; keys a key file wrapped refuses to start under Vault): each side reads
      ;; the data keys the other wrapped, rotated, rewrapped inside Vault, moved
      ;; to a context's own Transit key and back, and retired.
      (let [vault-key "skilj"
            vaulted (fn [& args]
                      (let [{:keys [exit out err]} (apply sh/sh binary (concat [key-file] args
                                                                               [:env (into {"SKILJ_PROBE_VAULT_KEY" vault-key}
                                                                                           (System/getenv))]))]
                        (when-not (zero? exit) (throw (ex-info err {:args args})))
                        (str/trim out)))
            provider ((requiring-resolve 'skilj.vault/vault-transit-provider-from-env) vault-key)
            pname "vault-transit:transit/skilj"
            start #(skilj/start! {:database-url vault-url :background? false :key-provider provider
                                  :contexts {"ledger" {:event-types [{:name "Noted" :schema {"type" "object"}}]}}})
            app (start)
            ks (:key-service app)
            ds (:ds app)
            tick! (requiring-resolve 'skilj.master-keys/tick!)
            rows #(skilj.db/query ds ["SELECT key_provider, master_key_version, count(*) AS n FROM bc_ledger.encryption_keys
                                       WHERE status = 'active' GROUP BY 1, 2 ORDER BY 1, 2"])
            clj-read (fn [subject ct] (enc/decrypt-leaf (enc/active-data-key ks ds "ledger" "customer" subject) ct))
            rust-read (fn [subject plaintext]
                        (vaulted "db-decrypt" vault-url "ledger" "customer" subject
                                 (enc/encrypt-leaf (enc/active-data-key ks ds "ledger" "customer" subject) plaintext)))]
        (try
          (enc/provision! ks ds "ledger" "customer" "v-clojure")
          (check "Rust reads through Vault the data key Clojure wrapped there" "vault 1" (rust-read "v-clojure" "vault 1"))
          (let [ct (vaulted "db-encrypt" vault-url "ledger" "customer" "v-rust" "vault 2")]
            (check "Clojure reads through Vault the one Rust wrapped" "vault 2" (clj-read "v-rust" ct)))
          (check "both stored as Transit's ciphertext, under the key's name" [{:key_provider pname :master_key_version 1 :n 2}]
                 (rows))
          (check "Rust rotates the Transit key" "2" (vaulted "db-rotate" vault-url))
          (check "Clojure rotates after it" 3 ((requiring-resolve 'skilj.master-keys/rotate!) ds provider nil {}))
          (tick! ds ks {:retire-after (java.time.Duration/ofDays 1)})
          (check "Clojure rewraps them inside Vault to its version" [{:key_provider pname :master_key_version 3 :n 2}] (rows))
          (check "Rust reads the data keys Clojure rewrapped" "vault 3" (rust-read "v-rust" "vault 3"))
          (check "Rust gives the context its own Transit key" (str pname "-ledger")
                 (vaulted "db-assign" vault-url "ledger" "skilj-ledger"))
          (check "Rust moves the data keys to it" "2 0" (vaulted "db-rewrap" vault-url "ledger"))
          (check "Clojure reads the data keys Rust moved" "vault 4"
                 (do (enc/clear-cache! ks) (clj-read "v-clojure" (enc/encrypt-leaf (enc/active-data-key ks ds "ledger" "customer" "v-clojure") "vault 4"))))
          ((requiring-resolve 'skilj.master-keys/assign!) ds ks "ledger" nil false nil)
          (tick! ds ks {:retire-after (java.time.Duration/ofDays 1)})
          (check "Clojure moves them back to the default key" [{:key_provider pname :master_key_version 3 :n 2}] (rows))
          (check "Rust reads the data keys Clojure moved" "vault 5" (rust-read "v-clojure" "vault 5"))
          (check "Rust retires the default key's old versions at Vault" "true" (vaulted "db-retire" vault-url "-"))
          (check "Clojure still reads after the retirement" "vault 6"
                 (do (enc/clear-cache! ks) (clj-read "v-rust" (enc/encrypt-leaf (enc/active-data-key ks ds "ledger" "customer" "v-rust") "vault 6"))))
          (finally (skilj/stop! app)))
        (let [app (start)]
          (try
            (check "Clojure's startup check passes on the data keys both wrapped" 2
                   (count (keep #(enc/active-data-key (:key-service app) (:ds app) "ledger" "customer" %) ["v-clojure" "v-rust"])))
            (finally (skilj/stop! app))))))
    (println @failures "differ")
    (System/exit (if (zero? @failures) 0 1))))
