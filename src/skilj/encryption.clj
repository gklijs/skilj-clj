(ns skilj.encryption
  "Encryption of sensitive fields, as skilj (Rust) does it, so either runtime
  reads what the other wrote.

  A type declares sensitive fields, each `{:field \"ssn\" :subject-key
  \"customer\" :subject-field \"customer_id\"}`: the string at `field` is
  stored encrypted under the data key of its subject - the `subject-key` and
  the payload's value at `subject-field`. Each subject has one data key, a
  random AES-256 key provisioned on first use in the bounded context's
  `encryption_keys` table, stored wrapped by a key provider. Forgetting a
  subject destroys its key, and with it every value encrypted under it.

  A leaf is stored as base64 of a 12-byte nonce followed by AES-256-GCM of
  its text (no associated data), the text being the string itself, or the
  JSON of a value that isn't one. A key provider wraps a data key the same
  way under its own master key, prefixing the nonce.

  Key providers, the same files Rust reads:

  - `(key-file-provider path)`: a JSON key ring at `path`, created with a
    first random key when missing - skilj's `KeyFileProvider`. A bounded
    context assigned a key of its own uses `<stem>-<key>.json` beside it.
  - `(in-memory-provider bytes)`: a fixed 32-byte key, for tests -
    skilj's `InMemoryKeyProvider`.
  - `skilj.vault/vault-transit-provider`: a Vault or OpenBao Transit key -
    skilj's `VaultTransitProvider`.

  A provider is a map of functions: `:name`, `:wrap`, `:unwrap`, `:versions`,
  `:rotate`, `:retire-below`, `:key`, `:create` and `:delete`, and optionally
  the batch operations `:wrap-batch`, `:unwrap-batch` and `:rewrap`
  (`wrap-batch`, `unwrap-batch` and `rewrap-batch` give the defaults)."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.tools.logging :as log]
            [next.jdbc :as jdbc]
            [skilj.db :as db]
            [skilj.json :as json]
            [skilj.query :as q])
  (:import (java.nio ByteBuffer)
           (java.nio.channels FileChannel)
           (java.nio.charset StandardCharsets)
           (java.nio.file CopyOption FileAlreadyExistsException FileSystemException Files Path StandardCopyOption StandardOpenOption)
           (java.nio.file.attribute FileAttribute PosixFilePermissions)
           (java.security MessageDigest SecureRandom)
           (java.util Base64)
           (javax.crypto Cipher)
           (javax.crypto.spec GCMParameterSpec SecretKeySpec)))

(defn- fail [error msg & [data]]
  (throw (ex-info msg (assoc data :skilj/error error))))

;; --- AES-256-GCM -------------------------------------------------------------

(def ^:private random (SecureRandom.))

(defn random-bytes ^bytes [n]
  (let [b (byte-array n)] (.nextBytes random b) b))

(defn- concat-bytes ^bytes [^bytes a ^bytes b]
  (let [out (byte-array (+ (alength a) (alength b)))]
    (System/arraycopy a 0 out 0 (alength a))
    (System/arraycopy b 0 out (alength a) (alength b))
    out))

(defn seal
  "AES-256-GCM of `plaintext` under `key` and the 12-byte `nonce`, no
  associated data: the ciphertext followed by the 16-byte tag, as ring's
  `seal_in_place_append_tag` gives it."
  ^bytes [^bytes key ^bytes nonce ^bytes plaintext]
  (let [c (Cipher/getInstance "AES/GCM/NoPadding")]
    (.init c Cipher/ENCRYPT_MODE (SecretKeySpec. key "AES") (GCMParameterSpec. 128 nonce))
    (.doFinal c plaintext)))

(defn open
  "The plaintext `sealed` (ciphertext and tag) holds, or throws
  `:encryption-decrypt-failed`."
  ^bytes [^bytes key ^bytes nonce ^bytes sealed]
  (try
    (let [c (Cipher/getInstance "AES/GCM/NoPadding")]
      (.init c Cipher/DECRYPT_MODE (SecretKeySpec. key "AES") (GCMParameterSpec. 128 nonce))
      (.doFinal c sealed))
    (catch Exception _
      (fail :encryption-decrypt-failed
            "AEAD decryption failed - corrupted or tampered ciphertext, or the wrong key"))))

(defn- split-nonce [^bytes combined]
  (when (< (alength combined) 12)
    (fail :encryption-decrypt-failed
          "AEAD decryption failed - corrupted or tampered ciphertext, or the wrong key"))
  [(java.util.Arrays/copyOfRange combined 0 12)
   (java.util.Arrays/copyOfRange combined 12 (alength combined))])

(defn encrypt-leaf
  "skilj's `encrypt_leaf`: base64 of nonce, ciphertext and tag."
  ^String [^bytes data-key ^String plaintext]
  (let [nonce (random-bytes 12)]
    (.encodeToString (Base64/getEncoder)
                     (concat-bytes nonce (seal data-key nonce (.getBytes plaintext StandardCharsets/UTF_8))))))

(defn decrypt-leaf
  "skilj's `decrypt_leaf`."
  ^String [^bytes data-key ^String ciphertext]
  (let [combined (try (.decode (Base64/getDecoder) ciphertext)
                      (catch Exception _ (fail :encryption-decrypt-failed "AEAD decryption failed - corrupted or tampered ciphertext, or the wrong key")))
        [nonce sealed] (split-nonce combined)]
    (String. (open data-key nonce sealed) StandardCharsets/UTF_8)))

;; --- key providers -----------------------------------------------------------

(defn- hex [^bytes b] (apply str (map #(format "%02x" (bit-and % 0xff)) b)))

(defn- unhex [^String s]
  (when (and (string? s) (= 64 (count s)) (re-matches #"[0-9a-fA-F]+" s))
    (byte-array (map #(unchecked-byte (Integer/parseInt (apply str %) 16)) (partition 2 s)))))

(defn- new-keyring [^bytes first-key]
  {"versions" [{"version" 1 "key" (hex first-key)}] "min_decryption_version" 1})

(defn- keyring-latest [keyring] (get (last (get keyring "versions")) "version" 0))

(defn- keyring-versions
  "skilj's `KeyVersions`: the latest version and the oldest one still
  readable."
  [keyring]
  {:latest (keyring-latest keyring) :min-decryption (get keyring "min_decryption_version" 1)})

(defn- keyring-rotate
  "skilj's `Keyring::rotate`: a new random version after the latest, refusing
  to advance past `Integer/MAX_VALUE` (2147483647)."
  ([keyring] (keyring-rotate "local" keyring))
  ([provider keyring]
   (let [latest (long (keyring-latest keyring))]
     (when (>= latest (long Integer/MAX_VALUE))
       (fail :encryption-key-provider-refused
             (str "key provider " provider " refused: cannot rotate past version " Integer/MAX_VALUE)))
     (update keyring "versions" (fnil conj []) {"version" (inc latest) "key" (hex (random-bytes 32))}))))

(defn- keyring-retire-below
  "skilj's `Keyring::retire_below`: every version below `version` (at most
  the latest) loses its key and can no longer unwrap."
  [keyring version]
  (let [version (min version (keyring-latest keyring))]
    (-> keyring
        (update "versions" (fn [vs] (mapv #(if (< (get % "version") version) (dissoc % "key") %) vs)))
        (update "min_decryption_version" (fnil max 1) version))))

(defonce ^:private key-file-lock (Object.))

(defn- keyring-key [provider keyring version]
  (when (< version (get keyring "min_decryption_version" 0))
    (fail :encryption-key-version-retired
          (str "the master key version " version " this data key is wrapped under is retired")))
  (let [stored (some #(when (= version (get % "version")) %) (get keyring "versions"))]
    (when-not (get stored "key")
      (fail :encryption-key-version-retired
            (str "the master key version " version " this data key is wrapped under is retired")))
    (or (unhex (get stored "key"))
        (fail :encryption-key-provider-refused
              (str "key provider " provider " refused: version " version " is not a 32-byte hex key")))))

(defn- keyring-wrap [provider keyring ^bytes data-key]
  (let [version (keyring-latest keyring)
        key (keyring-key provider keyring version)
        nonce (random-bytes 12)]
    {:version version :ciphertext (concat-bytes nonce (seal key nonce data-key))}))

(defn- keyring-unwrap [provider keyring {:keys [version ciphertext]}]
  (let [[nonce sealed] (split-nonce ciphertext)
        opened (open (keyring-key provider keyring version) nonce sealed)]
    (when-not (= 32 (alength ^bytes opened))
      (fail :encryption-decrypt-failed "AEAD decryption failed - corrupted or tampered ciphertext, or the wrong key"))
    opened))

(defn valid-key-name!
  "Refuses a key name skilj refuses: 1 to 64 ASCII letters, digits, `-` and
  `_`, since it ends up in a Vault path and a file name."
  [key]
  (when-not (and (string? key) (<= 1 (count key) 64) (re-matches #"[A-Za-z0-9_-]+" key))
    (fail :encryption-key-provider-refused
          (str "key provider skilj refused: key name " (pr-str key)
               " must be 1 to 64 ASCII letters, digits, '-' or '_'"))))

(defn in-memory-provider
  "skilj's `InMemoryKeyProvider` over the 32-byte master key `master-key`
  (random when omitted). Its name is \"in-memory\"."
  ([] (in-memory-provider (random-bytes 32)))
  ([^bytes master-key]
   (let [rings (atom {"" (new-keyring master-key)})
         make (fn make [key name]
                {:name name
                 :wrap (fn [data-key] (keyring-wrap name (or (@rings key) (fail :encryption-key-provider-refused (str "key provider " name " refused: the key does not exist"))) data-key))
                 :unwrap (fn [wrapped] (keyring-unwrap name (or (@rings key) (fail :encryption-key-provider-refused (str "key provider " name " refused: the key does not exist"))) wrapped))
                 :key (fn [k] (valid-key-name! k) (make k (str "in-memory:" k)))
                 :create (fn [] (if (@rings key)
                                  false
                                  (do (swap! rings assoc key (new-keyring (random-bytes 32))) true)))
                 :versions (fn [] (keyring-versions (or (@rings key) (fail :encryption-key-provider-refused (str "key provider " name " refused: the key does not exist")))))
                 :rotate (fn [] (keyring-latest (get (swap! rings update key (fn [r] (when-not r (fail :encryption-key-provider-refused (str "key provider " name " refused: the key does not exist"))) (keyring-rotate name r))) key)))
                 :retire-below (fn [version]
                                 (swap! rings update key (fn [r] (when-not r (fail :encryption-key-provider-refused (str "key provider " name " refused: the key does not exist"))) (keyring-retire-below r version)))
                                 nil)
                 :delete (fn [] (swap! rings dissoc key) nil)})]
     (make "" "in-memory"))))

(defn- read-keyring [name ^java.io.File file]
  (try (json/read-str (slurp file :encoding "UTF-8"))
       (catch java.io.FileNotFoundException e
         (fail :encryption-key-provider-unavailable (str "key provider " name " is unavailable: " (.getPath file) ": "
                                                          (.getMessage e))))
       (catch Exception e
         (fail :encryption-key-provider-refused (str "key provider " name " refused: " (.getPath file)
                                                     ": not a skilj key file: " (.getMessage e))))))

(def ^:private ^java.util.Set owner-only-options
  #{StandardOpenOption/WRITE StandardOpenOption/CREATE_NEW})

(def ^:private ^"[Ljava.nio.file.attribute.FileAttribute;" owner-only-attrs
  (into-array FileAttribute
              [(PosixFilePermissions/asFileAttribute
                (PosixFilePermissions/fromString "rw-------"))]))

(defn- open-owner-only
  "Opens a new file at `path` for writing with `CREATE_NEW` and POSIX mode
  `0600` (`rw-------`) from creation. Retries without POSIX attributes only
  when the filesystem throws `UnsupportedOperationException`."
  ^FileChannel [^Path path]
  (try
    (FileChannel/open path owner-only-options owner-only-attrs)
    (catch UnsupportedOperationException _
      (FileChannel/open path owner-only-options (make-array FileAttribute 0)))))

(defn- format-keyring
  "Formats `keyring` with serde_json's two-space pretty indentation."
  ^String [keyring]
  (str "{\n  \"versions\": [\n"
       (str/join ",\n" (map (fn [{:strs [version key]}]
                              (str "    {\n      \"version\": " version
                                   (when key (str ",\n      \"key\": \"" key "\""))
                                   "\n    }"))
                            (get keyring "versions")))
       "\n  ],\n  \"min_decryption_version\": " (get keyring "min_decryption_version") "\n}"))

(defn- temp-keyring-path ^Path [^java.io.File file]
  (let [dir (.getParentFile (.getAbsoluteFile file))]
    (.mkdirs dir)
    (.toPath (io/file dir (str (.getName file) ".tmp." (hex (random-bytes 16)))))))

(defn- write-owner-only-file!
  "Creates `path` atomically as an owner-only file, writes `content` in full
  as UTF-8, calls `force(true)`, and deletes `path` if writing or syncing fails."
  [^Path path ^String content]
  (let [buf (ByteBuffer/wrap (.getBytes content StandardCharsets/UTF_8))]
    (with-open [ch (open-owner-only path)]
      (try
        (while (.hasRemaining buf)
          (.write ch buf))
        (.force ch true)
        (catch Throwable t
          (try (Files/deleteIfExists path)
               (catch Throwable cleanup (.addSuppressed t cleanup)))
          (throw t))))))

(defn- delete-if-exists! [^Path p]
  (Files/deleteIfExists p))

(defn- delete-temp-safely!
  "Removes a temporary keyring file, suppressing cleanup failures onto `cause`
  when one is already in flight."
  [^Path tmp ^Throwable cause]
  (try (delete-if-exists! tmp)
       (catch Throwable cleanup
         (if cause (.addSuppressed cause cleanup) (throw cleanup)))))

(defn- delete-temp-quietly!
  "Removes a temporary keyring file after publication or duplicate refusal,
  logging cleanup failures so callers observe the primary outcome."
  [^Path tmp]
  (try (delete-if-exists! tmp)
       (catch Throwable cleanup
         (log/warn cleanup "failed to remove temporary keyring file" (str tmp)))))

(defn- write-keyring! [^java.io.File file keyring]
  (let [tmp (temp-keyring-path file)]
    (write-owner-only-file! tmp (format-keyring keyring))
    (try
      (Files/move tmp (.toPath file) (into-array StandardCopyOption [StandardCopyOption/ATOMIC_MOVE]))
      (catch Throwable t
        (delete-temp-safely! tmp t)
        (throw t)))))

(defn- create-hard-link!
  [^Path target ^Path tmp]
  (Files/createLink target tmp))

(defn- create-keyring!
  "Publishes a new owner-only keyring to `file` without overwriting a file
  created concurrently by another process such as Rust skilj. Writes and
  fsyncs the complete `0600` keyring JSON to a temporary file, then links it
  into place with `Files/createLink` and removes the temporary link quietly
  (logging rather than throwing if unlink fails). When hard links are
  unsupported (`UnsupportedOperationException` or any `FileSystemException`
  other than `FileAlreadyExistsException`), publishes the already-fsynced
  temporary file via non-replacing `Files/move` so readers never observe a
  partial or truncated file. Returns true when this call created `file`, or
  false when `file` already existed."
  [^java.io.File file keyring]
  (let [target (.toPath file)
        tmp (temp-keyring-path file)]
    (write-owner-only-file! tmp (format-keyring keyring))
    (let [result (try
                   (try
                     (create-hard-link! target tmp)
                     :linked
                     (catch UnsupportedOperationException _ :fallback)
                     (catch FileAlreadyExistsException _ :exists)
                     (catch FileSystemException _ :fallback))
                   (catch Throwable t
                     (delete-temp-safely! tmp t)
                     (throw t)))]
      (case result
        :linked (do (delete-temp-quietly! tmp)
                    true)
        :exists (do (delete-temp-quietly! tmp)
                    false)
        :fallback (try
                    (Files/move tmp target (make-array CopyOption 0))
                    true
                    (catch FileAlreadyExistsException _
                      (delete-temp-quietly! tmp)
                      false)
                    (catch Throwable t
                      (delete-temp-safely! tmp t)
                      (throw t)))))))

(defn key-file-provider
  "skilj's `KeyFileProvider` on the key ring at `path` (created with a
  random first key when missing). Its name is \"file\"; a bounded context's
  own key `k` is the ring `<stem>-k.json` beside it, named \"file:k\"."
  [path]
  (let [make (fn make [^java.io.File file name]
               {:name name
                :wrap (fn [data-key] (keyring-wrap name (read-keyring name file) data-key))
                :unwrap (fn [wrapped] (keyring-unwrap name (read-keyring name file) wrapped))
                :key (fn [k]
                       (valid-key-name! k)
                       (let [stem (str/replace (.getName file) #"\.[^.]*$" "")]
                         (make (io/file (.getParentFile (.getAbsoluteFile file)) (str stem "-" k ".json"))
                               (str "file:" k))))
                :create (fn [] (locking key-file-lock
                                 (if (.exists file)
                                   false
                                   (create-keyring! file (new-keyring (random-bytes 32))))))
                :versions (fn [] (keyring-versions (read-keyring name file)))
                ;; Read, add a version and write back atomically, under a lock
                ;; file beside the ring, as skilj's KeyFileProvider changes it.
                :rotate (fn [] (locking key-file-lock
                                 (let [ring (keyring-rotate name (read-keyring name file))]
                                   (write-keyring! file ring)
                                   (keyring-latest ring))))
                :retire-below (fn [version]
                                (locking key-file-lock
                                  (write-keyring! file (keyring-retire-below (read-keyring name file) version)))
                                nil)
                ;; Every version, for good: what it wrapped can't be unwrapped again.
                :delete (fn [] (Files/deleteIfExists (.toPath file)) nil)})
        root (make (io/file path) "file")]
    ((:create root))
    root))

;; --- the key service ---------------------------------------------------------

(defn legacy-master-key
  "skilj's `EncryptionMasterKey`: the raw 32-byte master key (bytes, or 64
  hex digits) a version of skilj before key providers wrapped data keys
  under, or throws `:invalid-config`."
  ^bytes [k]
  (let [b (cond (bytes? k) k
                (string? k) (unhex k))]
    (when-not (and b (= 32 (alength ^bytes b)))
      (fail :invalid-config "the legacy encryption master key must be 32 bytes, or 64 hex digits"))
    b))

(defn key-service
  "What the engine keeps for a key provider: the provider, every provider
  named so far (a bounded context's own keys), a cache of unwrapped data
  keys and, while a deployment still has them, the legacy master key that
  wrapped data keys before key providers (skilj's
  `KeyService::with_legacy_master_key`)."
  ([provider] (key-service provider nil))
  ([provider legacy]
   {:provider provider
    :providers (atom {(:name provider) provider})
    :legacy (some-> legacy legacy-master-key)
    :cache (atom {})}))

(defn clear-cache!
  "Forgets every unwrapped data key, as skilj does after a retirement or a
  deletion: a data key under a version retired since must not still read."
  [ks]
  (some-> (:cache ks) (reset! {}))
  nil)

(defn provider-for [{:keys [provider providers]} key-name]
  (if key-name
    (let [p ((:key provider) key-name)]
      (get (swap! providers #(if (contains? % (:name p)) % (assoc % (:name p) p))) (:name p)))
    provider))

(defn register-known-keys!
  "Makes every key skilj keeps state for known to the key service, so a data
  key wrapped by any of them finds its key."
  [ks connectable]
  (doseq [{:keys [key]} (db/query connectable ["SELECT key FROM encryption_master_keys WHERE key IS NOT NULL"])]
    (provider-for ks key)))

(def ^:private cache-ttl-ms (* 5 60 1000))

(defn- cache-key [provider-name ^bytes ciphertext]
  (str provider-name ":" (hex (.digest (MessageDigest/getInstance "SHA-256") ciphertext))))

(defn- unwrap-legacy
  "skilj's `unwrap_data_key`: the data key a legacy row holds, AES-256-GCM
  of it under the legacy master key with the row's 12-byte nonce."
  [legacy wrapped nonce]
  (when-not legacy
    (fail :encryption-legacy-master-key-required
          (str "data keys wrapped before key providers are stored: configure the master key they were "
               "wrapped under with SkiljBuilder::legacy_encryption_master_key until they are rewrapped")))
  (when-not (and nonce wrapped (= 12 (alength ^bytes nonce)))
    (fail :encryption-decrypt-failed "AEAD decryption failed - corrupted or tampered ciphertext, or the wrong key"))
  (let [opened (open legacy nonce wrapped)]
    (when-not (= 32 (alength opened))
      (fail :encryption-decrypt-failed "AEAD decryption failed - corrupted or tampered ciphertext, or the wrong key"))
    opened))

(defn- known-provider
  "The provider named `key-provider` the key service knows, after making the
  recorded keys known once more if it doesn't, or throws
  `encryption_key_provider_changed`."
  [{:keys [providers] :as ks} connectable key-provider]
  (or (get @providers key-provider)
      (do (register-known-keys! ks connectable) (get @providers key-provider))
      (fail :encryption-key-provider-changed
            (str "data keys are wrapped by key provider " key-provider ", but "
                 (get-in ks [:provider :name]) " is configured: configure the provider, and the key, that wrapped them"))))

(defn- unwrap-provided [{:keys [cache] :as ks} connectable key-provider version wrapped cache?]
  (let [ck (cache-key key-provider wrapped)
        hit (when cache? (get @cache ck))]
    (if (and hit (< (- (System/currentTimeMillis) (:at hit)) cache-ttl-ms))
      (:data-key hit)
      (let [p (known-provider ks connectable key-provider)
            data-key ((:unwrap p) {:version version :ciphertext wrapped})]
        (when cache? (swap! cache assoc ck {:data-key data-key :at (System/currentTimeMillis)}))
        data-key))))

(defn unwrap-stored
  "The data key of an `encryption_keys` row (`key_provider`,
  `master_key_version`, `wrapped_key`, `wrap_nonce`), through the provider
  that wrapped it; from the cache when `cache?`. A row naming no provider or
  no version is from before key providers: it is unwrapped by the legacy
  master key, with its own nonce, and never cached, as skilj does it
  (`encryption_legacy_master_key_required` without one)."
  [{:keys [legacy] :as ks} connectable {:keys [key_provider master_key_version wrapped_key wrap_nonce]} cache?]
  (if (or (nil? key_provider) (nil? master_key_version))
    (unwrap-legacy legacy wrapped_key wrap_nonce)
    (unwrap-provided ks connectable key_provider master_key_version wrapped_key cache?)))

;; --- batches (docs/architecture.md §246) -------------------------------------
;;
;; A batch operation answers one result per input, in order: the value, or
;; the `ExceptionInfo` refusing that one input. One that throws fails the
;; whole batch (a provider that doesn't answer, a token without the right).

(defn- refusal? [r] (instance? Throwable r))

(defn- sized [provider expected results]
  (when-not (= expected (count results))
    (fail :encryption-key-provider-refused
          (str "key provider " provider " refused: answered " (count results) " results for " expected " inputs")))
  (vec results))

(defn unwrap-batch
  "skilj's `KeyProvider::unwrap_batch`: the provider's own `:unwrap-batch`
  (one request for the batch), else its `:unwrap` on each wrap."
  [provider wrapped]
  (sized (:name provider) (count wrapped)
         (if-let [f (:unwrap-batch provider)]
           (f (vec wrapped))
           (mapv #(try ((:unwrap provider) %) (catch clojure.lang.ExceptionInfo e e)) wrapped))))

(defn wrap-batch
  "skilj's `KeyProvider::wrap_batch`: each data key wrapped under the latest
  version; any failure fails the batch."
  [provider data-keys]
  (sized (:name provider) (count data-keys)
         (if-let [f (:wrap-batch provider)]
           (f (vec data-keys))
           (mapv (:wrap provider) data-keys))))

(defn rewrap-batch
  "skilj's `KeyProvider::rewrap`: each wrap wrapped anew under the latest
  version, one the key refuses not failing the rest. The provider's own
  `:rewrap` (Vault's, the data keys never leaving it), else `unwrap-batch`
  then `wrap-batch` of the data keys that unwrapped."
  [provider wrapped]
  (if-let [f (:rewrap provider)]
    (sized (:name provider) (count wrapped) (f (vec wrapped)))
    (let [unwrapped (unwrap-batch provider wrapped)
          rewrapped (wrap-batch provider (remove refusal? unwrapped))]
      (first (reduce (fn [[out more] r]
                       (if (refusal? r) [(conj out r) more] [(conj out (first more)) (rest more)]))
                     [[] rewrapped] unwrapped)))))

(defn unwrap-stored-batch
  "skilj's `KeyService::unwrap_batch`: the data key each of `rows` (as
  `unwrap-stored` takes them) holds, one result per row, in order, for the
  rows of a rewrap batch. The ones a key wrapped go to that key in one
  `unwrap-batch`; a legacy one is unwrapped here. A cached data key is
  answered from the cache, but nothing is added to it: what was read is
  about to be stored under another wrap. A batch its key couldn't answer has
  that error on each of its items."
  [{:keys [legacy cache] :as ks} connectable rows]
  (let [rows (vec rows)
        now (System/currentTimeMillis)
        answered (volatile! (vec (repeat (count rows) nil)))
        batches (volatile! (sorted-map))]
    (doseq [[i {:keys [key_provider master_key_version wrapped_key wrap_nonce]}] (map-indexed vector rows)]
      (if (or (nil? key_provider) (nil? master_key_version))
        (vswap! answered assoc i (try (unwrap-legacy legacy wrapped_key wrap_nonce)
                                      (catch clojure.lang.ExceptionInfo e e)))
        (let [hit (get @cache (cache-key key_provider wrapped_key))]
          (if (and hit (< (- now (:at hit)) cache-ttl-ms))
            (vswap! answered assoc i (:data-key hit))
            (vswap! batches update key_provider (fnil conj [])
                    [i {:version master_key_version :ciphertext wrapped_key}])))))
    (doseq [[provider-name items] @batches]
      (let [results (try (unwrap-batch (known-provider ks connectable provider-name) (mapv second items))
                         (catch clojure.lang.ExceptionInfo e (repeat (count items) e)))]
        (doseq [[[i] r] (map vector items results)]
          (vswap! answered assoc i r))))
    @answered))

(defn- readable-after-all!
  "skilj's `unwrap_row` for a row a rewrap marked unreadable that unwraps
  after all (docs/architecture.md §247): the key the bounded context uses
  has its rewrap made pending again (`mark_data_keys_behind_for`) when the
  row is behind it, then the mark is cleared - in that order, as a rewrap
  batch locks them, and in one transaction (the caller's, if any)."
  [ks connectable context {:keys [id key_provider master_key_version wrapped_key]}]
  (jdbc/with-transaction [tx connectable]
    (let [its-key (:key (db/query-one tx ["SELECT key FROM encryption_key_assignments WHERE bounded_context = ?" context]))
          current (provider-for ks its-key)]
      (db/execute! tx ["UPDATE encryption_master_keys
                        SET rewrapped_at = NULL, assignment_epoch = assignment_epoch + 1
                        WHERE provider = ? AND (?::TEXT IS DISTINCT FROM provider OR ?::INTEGER IS NULL OR ? < version)"
                       (:name current) key_provider master_key_version master_key_version])
      (db/execute! tx [(str "UPDATE " (db/schema-ident context) ".encryption_keys SET unreadable_since = NULL"
                            " WHERE id = ? AND wrapped_key = ?") id wrapped_key]))))

(defn unwrap-row
  "The data key of the bounded context's active `encryption_keys` row,
  clearing its unreadable mark when it unwraps after all."
  [ks connectable context row]
  (let [data-key (unwrap-stored ks connectable row true)]
    (when (:unreadable_since row) (readable-after-all! ks connectable context row))
    data-key))

(def reserved-subject-key "secret")

(defn- active-key-row [connectable context subject-key subject-value & [lock]]
  (db/query-one connectable [(str "SELECT id, subject_key, subject_value, wrapped_key, wrap_nonce, key_provider,"
                                  " master_key_version, unreadable_since FROM " (db/schema-ident context) ".encryption_keys"
                                  " WHERE subject_key = ? AND subject_value = ? AND status = 'active'" lock)
                             subject-key subject-value]))

(defn- context-key-and-generation [connectable context]
  (or (db/query-one connectable ["SELECT c.generation::TEXT AS generation, a.key FROM bounded_contexts c
                                  LEFT JOIN encryption_key_assignments a ON a.bounded_context = c.name
                                  WHERE c.name = ?" context])
      (fail :unknown-bounded-context (str "no bounded context " context))))

(defn lock-generation!
  "Locks the bounded context's row (FOR KEY SHARE) and checks it is still the
  generation keys were resolved in - skilj's `lock_expected_generation`."
  [tx context generation]
  (let [current (:generation (db/query-one tx ["SELECT generation::TEXT AS generation FROM bounded_contexts
                                                WHERE name = ? FOR KEY SHARE" context]))]
    (when (not= current generation)
      (fail :bounded-context-changed (str "bounded context " context " was deleted or recreated meanwhile")))))

(defn generation [connectable context]
  (:generation (context-key-and-generation connectable context)))

(defn- store-wrapped!
  "Stores a data key `provider` wrapped as `wrapped`, on `tx`, if what was
  read before the wrap still holds - skilj's `store_wrapped_data_key`: the
  bounded context's key is still `key`, and the key's state row, taken FOR
  SHARE, is still `incarnation` and retires no version the wrap is under.
  The inserted row's `{:id ..}`, or `::stale` or `::lost-race`."
  [tx context key incarnation provider wrapped subject-key subject-value]
  (let [current-key (:key (db/query-one tx ["SELECT key FROM encryption_key_assignments
                                             WHERE bounded_context = ?" context]))
        state (db/query-one tx ["SELECT incarnation::TEXT AS incarnation, retired_below
                                 FROM encryption_master_keys WHERE provider = ? FOR SHARE"
                                (:name provider)])
        current? (and (= current-key key)
                      (cond
                        (and incarnation state) (and (= incarnation (:incarnation state))
                                                     (<= (:retired_below state) (:version wrapped)))
                        state (and (nil? key) (<= (:retired_below state) (:version wrapped)))
                        :else (nil? key)))]
    (if-not current?
      ::stale
      (or (db/query-one tx [(str "INSERT INTO " (db/schema-ident context) ".encryption_keys"
                                 " (subject_key, subject_value, status, created_at, wrapped_key,"
                                 " key_provider, master_key_version)"
                                 " VALUES (?, ?, 'active', now(), ?, ?, ?)"
                                 " ON CONFLICT (subject_key, subject_value) WHERE status = 'active'"
                                 " DO NOTHING RETURNING id")
                            subject-key subject-value (:ciphertext wrapped) (:name provider)
                            (int (:version wrapped))])
          ::lost-race))))

(defn- provision-on!
  "`provision!`'s body, on the pool `ds` or, with `tx`, in the caller's
  transaction, which holds the bounded context's row. `expected-generation`,
  when given, is the bounded context's lifetime the caller's work belongs
  to: another one is `:bounded-context-changed`."
  [ks ds tx expected-generation context subject-key subject-value]
  (let [conn (or tx ds)]
    (loop [attempt 0]
      (when (>= attempt 5)
        (fail :encryption-key-provisioning-failed "the subject's key couldn't be provisioned; try again"))
      (if-let [row (active-key-row conn context subject-key subject-value)]
        {:id (:id row) :data-key (unwrap-row ks conn context row)}
        (let [{:keys [generation key]} (context-key-and-generation conn context)
              _ (when (and expected-generation (not= expected-generation generation))
                  (fail :bounded-context-changed (str "bounded context " context " was deleted or recreated meanwhile")))
              provider (provider-for ks key)
              incarnation (:incarnation (db/query-one conn ["SELECT incarnation::TEXT AS incarnation FROM encryption_master_keys
                                                             WHERE provider = ?" (:name provider)]))]
          (if (and key (nil? incarnation))
            (recur (inc attempt))
            (let [data-key (random-bytes 32)
                  wrapped ((:wrap provider) data-key)
                  stored (if tx
                           (store-wrapped! tx context key incarnation provider wrapped subject-key subject-value)
                           (jdbc/with-transaction [t ds]
                             (lock-generation! t context generation)
                             (store-wrapped! t context key incarnation provider wrapped subject-key subject-value)))]
              (if (map? stored)
                (do (swap! (:cache ks) assoc (cache-key (:name provider) (:ciphertext wrapped))
                           {:data-key data-key :at (System/currentTimeMillis)})
                    {:id (:id stored) :data-key data-key})
                (recur (inc attempt))))))))))

(defn provision!
  "The data key of the subject, provisioned when it has none - skilj's
  `provision_encryption_key`: `{:id .. :data-key ..}`. Wrapped under the
  bounded context's own key when it is assigned one, and stored only while
  that key is still current and not retired below the wrap's version."
  [ks ds context subject-key subject-value]
  (when (= reserved-subject-key subject-key)
    (fail :reserved-subject-key (str "the subject key " (pr-str subject-key) " is reserved")))
  (provision-on! ks ds nil nil context subject-key subject-value))

(defn provision-in!
  "`provision!` in the caller's transaction `tx`, which already holds the
  bounded context's row (`lock-generation!` with `generation`) - skilj's
  `get_or_create_encryption_key_on`. A key stored here becomes durable with
  the caller's work, or not at all. The reserved subject key isn't refused:
  `skilj.secrets` provisions its versions' keys this way."
  [ks tx generation context subject-key subject-value]
  (provision-on! ks nil tx generation context subject-key subject-value))

(defn active-data-key
  "The data key of the subject, or nil when it has none (never provisioned,
  or forgotten)."
  [ks connectable context subject-key subject-value]
  (some->> (active-key-row connectable context subject-key subject-value) (unwrap-row ks connectable context)))

;; --- projection state --------------------------------------------------------

(defn decrypt-leaves
  "The parsed JSON `value` with every string in it, at any depth, that
  decrypts under `data-key` replaced by its plaintext - skilj's
  `decrypt_ciphertext_leaves`. Any other string, plain or encrypted for
  another subject, stays as it is."
  [data-key value]
  (cond (string? value) (try (decrypt-leaf data-key value) (catch Exception _ value))
        (map? value) (reduce-kv (fn [m k v] (assoc m k (decrypt-leaves data-key v))) value value)
        (sequential? value) (mapv #(decrypt-leaves data-key %) value)
        :else value))

(defn reveal-projection-state
  "A projection instance's state (parsed JSON) for a reader entitled to its
  subject: decrypted under the active data key of `subject-key` (the
  projection's declared one) and the instance `key`, and no other subject's.
  Left as it is without such a key, for a forgotten subject, or when
  `subject-key` is reserved - skilj's `projection_subject_data_key` and
  `read_projection`. A key stored while there is no key service throws
  `:encryption-master-key-not-configured`."
  [ks connectable context subject-key key state]
  (if-let [row (when (and subject-key (not= reserved-subject-key subject-key))
                 (active-key-row connectable context subject-key key))]
    (do (when (nil? ks)
          (fail :encryption-master-key-not-configured
                "a projection's subject has a data key, but no key provider was configured"))
        (decrypt-leaves (unwrap-row ks connectable context row) state))
    state))

;; --- sensitive fields --------------------------------------------------------

(defn sensitive-fields
  "A stored type's sensitive fields (its `sensitive_fields` JSON) as
  `[{:field :subject-key :subject-field}]`."
  [sensitive-fields-json]
  (mapv (fn [{:strs [field subject_key subject_field]}]
          {:field field :subject-key subject_key :subject-field subject_field})
        (or (json/read-str sensitive-fields-json) [])))

(defn ->json
  "Sensitive fields as skilj stores them."
  [fields]
  (mapv (fn [{:keys [field subject-key subject-field]}]
          {"field" field "subject_key" subject-key "subject_field" subject-field})
        fields))

(defn- field-value [payload field]
  (let [[outer inner] (str/split field #"\." 2)]
    (if inner
      (let [o (get payload outer)] (when (and (map? o) (contains? o inner)) [(get o inner)]))
      (when (contains? payload outer) [(get payload outer)]))))

(defn- set-field [payload field v]
  (let [[outer inner] (str/split field #"\." 2)]
    (if inner (assoc-in payload [outer inner] v) (assoc payload outer v))))

(defn subjects
  "The subjects the payload's sensitive fields name: `[[subject-key
  subject-value] ..]`, distinct, in declaration order - skilj's
  `sensitive_field_subjects`."
  [fields payload]
  (vec (distinct (keep (fn [{:keys [subject-key subject-field]}]
                         (when-let [[v] (field-value payload subject-field)]
                           (when-let [s (q/scalar->string v)] [subject-key s])))
                       fields))))

(defn- outer-not-object?
  "skilj's `payload_outer_is_non_object`: `field` is `outer.inner` and the
  payload's `outer` holds a value that isn't an object."
  [payload field]
  (let [[outer inner] (str/split field #"\." 2)]
    (boolean (and inner (contains? payload outer) (some? (get payload outer))
                  (not (map? (get payload outer)))))))

(defn protect
  "The payload (parsed JSON, string keys) with each sensitive field's value
  encrypted under its subject's data key - skilj's
  `try_protect_sensitive_fields`. `keys` maps `[subject-key subject-value]`
  to `{:id :data-key}`. Returns `{:payload .. :key-ids [..]}`, the ids of the
  keys used, distinct and in order. A sensitive field present without its
  subject is `:sensitive-field-without-subject`; a payload that isn't an
  object, or whose field's outer segment isn't one, is
  `:sensitive-field-unresolvable`. Subjects are read before any field is
  encrypted."
  [fields payload keys]
  (if (empty? fields)
    {:payload payload :key-ids []}
    (do
      (when-not (map? payload)
        (fail :sensitive-field-unresolvable
              "a declared sensitive field cannot be located on a payload that isn't a JSON object"))
      (let [subjects (mapv #(some-> (field-value payload (:subject-field %)) first q/scalar->string) fields)]
        (reduce (fn [{:keys [payload key-ids] :as acc} [{:keys [field subject-key]} subject]]
                  (if-let [[v] (field-value payload field)]
                    (let [_ (when-not subject
                              (fail :sensitive-field-without-subject
                                    "a sensitive field is present but its subject field is missing or not a scalar"))
                          {:keys [id data-key]} (or (get keys [subject-key subject])
                                                    (fail :encryption-key-not-active "this EncryptionKey is not active"))
                          plaintext (if (string? v) v (json/write-str v))]
                      {:payload (set-field payload field (encrypt-leaf data-key plaintext))
                       :key-ids (if (some #{id} key-ids) key-ids (conj key-ids id))})
                    (if (outer-not-object? payload field)
                      (fail :sensitive-field-unresolvable
                            "a declared sensitive field's nested path's outer segment isn't an object")
                      acc)))
                {:payload payload :key-ids []}
                (map vector fields subjects))))))

(defn redact-all
  "The payload with every sensitive field null - skilj's
  `redact_every_sensitive_field`, its fallback when it can't encrypt a
  scheduled event's payload. A payload that isn't an object, or whose
  field's outer segment isn't one, becomes null."
  [fields payload]
  (cond (empty? fields) payload
        (not (map? payload)) nil
        :else (reduce (fn [p {:keys [field]}]
                        (cond (field-value p field) (set-field p field nil)
                              (outer-not-object? p field) (reduced nil)
                              :else p))
                      payload fields)))

(defn reveal
  "The payload (parsed JSON) with each sensitive field decrypted, as
  `reveal-key` (fn [subject-key subject-value] data-key-or-nil) allows -
  skilj's `reveal_sensitive_fields`. A field whose key is gone throws
  `:encryption-key-not-active`."
  [fields payload reveal-key]
  (reduce (fn [p {:keys [field subject-key subject-field]}]
            (let [subject (some-> (field-value p subject-field) first q/scalar->string)
                  [ct] (field-value p field)]
              (if (and subject (string? ct))
                (let [k (or (reveal-key subject-key subject)
                            (fail :encryption-key-not-active "this EncryptionKey is not active"))]
                  (set-field p field (decrypt-leaf k ct)))
                p)))
          payload fields))

(defn resolve-keys!
  "The data keys for every subject the payload's sensitive fields name,
  provisioned as needed: `{[subject-key subject-value] {:id :data-key}}`.
  Throws `:encryption-master-key-not-configured` when the payload needs one
  and there is no key provider."
  [ks ds context fields payload]
  (let [subs (subjects fields payload)]
    (when (and (seq subs) (nil? ks))
      (fail :encryption-master-key-not-configured
            "sensitive_fields declares a field to encrypt, but no key provider was configured (SkiljBuilder::key_provider)"))
    (into {} (map (fn [[k v :as s]] [s (provision! ks ds context k v)])) subs)))

(defn decision-history
  "The events decide sees, each sensitive field decrypted - skilj's
  `decision_history`. An event whose sensitive history can't be recovered
  (its subject forgotten, its key unavailable) throws
  `:sensitive-history-unavailable`, naming the event, not the subject."
  [ks connectable context fields-of events]
  (if (every? #(empty? (fields-of (:event-type %))) events)
    events
    (let [keys (atom {})]
      (mapv (fn [{:keys [sequence event-type payload-json] :as e}]
              (let [fields (fields-of event-type)]
                (if (empty? fields)
                  e
                  (let [unavailable #(fail :sensitive-history-unavailable
                                           (str "cannot decide this command: sensitive history at event " sequence
                                                " (" event-type ") is unavailable; the subject may have been forgotten"
                                                " or its encryption key is unavailable")
                                           {:sequence sequence :event-type event-type})
                        payload (json/read-str payload-json)
                        revealed (try
                                   (reduce (fn [p {:keys [field subject-key subject-field]}]
                                             (let [[leaf] (field-value p field)]
                                               (cond
                                                 (nil? leaf) p
                                                 (not (string? leaf)) (unavailable)
                                                 :else
                                                 (let [subject (or (some-> (field-value p subject-field) first q/scalar->string)
                                                                   (unavailable))
                                                       _ (when (= reserved-subject-key subject-key) (unavailable))
                                                       k (or (get @keys [subject-key subject])
                                                             (let [k (when ks (active-data-key ks connectable context subject-key subject))]
                                                               (swap! keys assoc [subject-key subject] k)
                                                               k)
                                                             (unavailable))]
                                                   (set-field p field (try (decrypt-leaf k leaf)
                                                                           (catch clojure.lang.ExceptionInfo _ (unavailable))))))))
                                           payload fields)
                                   (catch clojure.lang.ExceptionInfo x
                                     (if (= :sensitive-history-unavailable (:skilj/error (ex-data x))) (throw x) (unavailable))))
                        text (json/write-str revealed)]
                    (assoc e :payload-json text :payload (json/read-keywordized text))))))
            events))))

(defn link-keys!
  "Records which keys a stored record's fields are encrypted under:
  `event_encryption_keys` or `command_encryption_keys`."
  [tx context table column record-id key-ids]
  (doseq [id key-ids]
    (db/execute! tx [(str "INSERT INTO " (db/schema-ident context) "." table " (" column ", encryption_key_id)"
                          " VALUES (?, ?)") record-id id])))

