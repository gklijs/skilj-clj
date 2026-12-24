(ns skilj.secrets
  "Secrets, as skilj (Rust) keeps them (docs/architecture.md §211, skilj-core's
  `secrets` and `db::put_secret_value` and the rest): rotatable, versioned
  credentials - an OAuth refresh token, an API key - that only an explicitly
  granted adapter may fetch, and that no normal read ever shows. Either
  runtime fetches what the other stored.

  A secret is not personal data. Each version is sealed under a data key of
  its own, in the bounded context's `encryption_keys` under the reserved
  subject key `secret` and the subject value `<name>#<version>`, wrapped by
  the key provider like any other data key. Storing a new version rotates
  the previous one, and revoking ends the current one; both destroy that
  version's key in the same transaction, so its value can't be recovered,
  not even from a database dump with the master key at hand. Only the
  ciphertext is stored (`secret_versions`), and the metadata these
  functions return has no value in it.

  Fetching needs a grant (`secret_grants`) naming the secret and the Role
  that fetches it. The grant is checked before the secret is looked up, so
  an ungranted caller can't tell a live secret from a missing one, and
  there is no admin override. A fetch records itself on the version's row
  (`last_read_at`, `last_read_by`), not as an event. Expiry is advisory: a
  fetch still answers an expired version; `secret-needs-refresh?` tells an
  adapter when to refresh one.

  A value travels as a `SecretValue`, which prints and logs as
  `#<SecretValue>` and that JSON can't serialize; `expose` is the one way
  to its text. Closing it (`with-open`) overwrites the characters it holds.
  The strings `expose` returns, and the database driver's buffers, aren't
  covered: it narrows how long a value lingers in memory, nothing more.

  In-process, so storing, revoking and granting are without access checks;
  a fetch checks its grant."
  (:require [next.jdbc :as jdbc]
            [skilj.db :as db]
            [skilj.encryption :as enc]
            [skilj.errors :as errors]
            [skilj.ids :as ids])
  (:import (java.nio ByteBuffer CharBuffer)
           (java.nio.charset CodingErrorAction StandardCharsets)
           (java.time Duration Instant OffsetDateTime ZoneOffset ZonedDateTime)
           (java.util Arrays Base64 Date)))

(def subject-key
  "The `encryption_keys.subject_key` every secret version's data key is
  under. Reserved: a sensitive field, a blob field, a blob upload or
  `forget-subject!` naming it is refused."
  enc/reserved-subject-key)

(defn reserved-subject-key?
  "Whether `k` is the subject key secrets own."
  [k]
  (= subject-key k))

(def max-name-length
  "The longest a secret name may be, in characters."
  256)

(defn- fail [code args & [data]]
  (throw (ex-info (errors/message code args) (assoc data :skilj/error code))))

(defn valid-secret-name?
  "skilj's `validate_secret_name`: 1 to 256 ASCII letters, digits, `_`, `.`
  and `-`. A name can't hold `#`, so no two versions share a subject value."
  [name]
  (boolean (and (string? name) (re-matches #"[A-Za-z0-9_.\-]{1,256}" name))))

(defn- check-name! [name]
  (when-not (valid-secret-name? name)
    (fail :secret-name-invalid {"MAX_NAME_LEN" max-name-length})))

(defn subject-value
  "The subject value a version's data key is under: `<name>#<version>`."
  [name version]
  (str name "#" version))

;; --- the value ---------------------------------------------------------------

(definterface ISecretValue
  (^String expose [])
  (^chars exposeChars []))

(deftype SecretValue [^:volatile-mutable ^chars buffer ^:volatile-mutable closed]
  ISecretValue
  (expose [_]
    (when closed (throw (IllegalStateException. "this SecretValue was closed")))
    (String. buffer))
  (exposeChars [_]
    (when closed (throw (IllegalStateException. "this SecretValue was closed")))
    buffer)
  java.io.Closeable
  (close [_]
    (when-not closed
      (Arrays/fill buffer (char 0))
      (set! closed true)))
  Object
  (toString [_] "#<SecretValue>"))

(defmethod print-method SecretValue [_ ^java.io.Writer w]
  (.write w "#<SecretValue>"))

(defn secret-value
  "A secret's plaintext, to store with `put-secret-value!`."
  ^SecretValue [^String plaintext]
  (when-not (string? plaintext)
    (throw (IllegalArgumentException. "a secret value is a string")))
  (SecretValue. (.toCharArray plaintext) false))

(defn expose
  "The text of a `SecretValue`: the one deliberate way to it."
  ^String [^SecretValue value]
  (.expose value))

(defn secret-value?
  [x]
  (instance? SecretValue x))

(defn- utf-8 ^bytes [^chars cs]
  (let [encoded (.encode (-> StandardCharsets/UTF_8 .newEncoder
                             (.onMalformedInput CodingErrorAction/REPORT)
                             (.onUnmappableCharacter CodingErrorAction/REPORT))
                         (CharBuffer/wrap cs))
        out (byte-array (.remaining encoded))]
    (.get encoded out)
    (when (.hasArray encoded) (Arrays/fill (.array encoded) (byte 0)))
    out))

(defn- from-utf-8 ^chars [^bytes bs]
  (let [decoded (.decode (-> StandardCharsets/UTF_8 .newDecoder
                             (.onMalformedInput CodingErrorAction/REPORT)
                             (.onUnmappableCharacter CodingErrorAction/REPORT))
                         (ByteBuffer/wrap bs))
        out (char-array (.remaining decoded))]
    (.get decoded out)
    (when (.hasArray decoded) (Arrays/fill (.array decoded) (char 0)))
    out))

(defn- decrypt-failed []
  (throw (ex-info "AEAD decryption failed - corrupted or tampered ciphertext, or the wrong key"
                  {:skilj/error :encryption-decrypt-failed})))

(defn- seal-value
  "skilj's `try_encrypt_leaf` of the value's text, without a string of it."
  ^String [^bytes data-key ^SecretValue value]
  (let [plain (utf-8 (.exposeChars value))
        nonce (enc/random-bytes 12)
        sealed (enc/seal data-key nonce plain)
        out (byte-array (+ 12 (alength sealed)))]
    (Arrays/fill plain (byte 0))
    (System/arraycopy nonce 0 out 0 12)
    (System/arraycopy sealed 0 out 12 (alength sealed))
    (.encodeToString (Base64/getEncoder) out)))

(defn- open-value
  "skilj's `decrypt_leaf`, into a `SecretValue`."
  ^SecretValue [^bytes data-key ^String ciphertext]
  (let [^bytes combined (try (.decode (Base64/getDecoder) ciphertext) (catch Exception _ (decrypt-failed)))
        _ (when (< (alength combined) 12) (decrypt-failed))
        plain (enc/open data-key (Arrays/copyOfRange combined 0 12)
                        (Arrays/copyOfRange combined 12 (alength combined)))]
    (try
      (SecretValue. (from-utf-8 plain) false)
      (catch java.nio.charset.CharacterCodingException _ (decrypt-failed))
      (finally (Arrays/fill plain (byte 0))))))

;; --- metadata ----------------------------------------------------------------

(def ^:private version-columns
  "id, name, version, status, expires_at, created_at, rotated_at, revoked_at, last_read_at, last_read_by")

(defn- secret-status
  "A stored status, failing closed: anything unknown is `:revoked`."
  [s]
  (case s "active" :active "rotated" :rotated :revoked))

(defn- row->secret [context row]
  {:bounded-context context
   :name (:name row)
   :version (:version row)
   :status (secret-status (:status row))
   :expires-at (db/->instant (:expires_at row))
   :created-at (db/->instant (:created_at row))
   :rotated-at (db/->instant (:rotated_at row))
   :revoked-at (db/->instant (:revoked_at row))
   :last-read-at (db/->instant (:last_read_at row))
   :last-read-by (:last_read_by row)})

(defn- row->grant [context row]
  {:id (:id row)
   :bounded-context context
   :name (:name row)
   :grantee-role-id (:grantee_role_id row)
   :status (if (= "active" (:status row)) :active :revoked)
   :created-at (db/->instant (:created_at row))
   :revoked-at (db/->instant (:revoked_at row))})

(defn- context-exists? [connectable context]
  (some? (db/query-one connectable ["SELECT 1 AS one FROM bounded_contexts WHERE name = ?" context])))

(defn- require-context! [connectable context]
  (when-not (context-exists? connectable context)
    (throw (ex-info (str "no bounded context " context) {:skilj/error :unknown-bounded-context}))))

(defn- active-row [connectable context name & [lock]]
  (db/query-one connectable [(str "SELECT " version-columns " FROM " (db/schema-ident context) ".secret_versions"
                                  " WHERE name = ? AND status = 'active'" lock)
                             name]))

(defn active-secret
  "The active version of the secret `name` in `context`, as metadata - never
  its value - or nil when it has none (or there is no such bounded
  context). skilj's `get_active_secret`."
  [engine context name]
  (let [ds (:ds engine)]
    (when (context-exists? ds context)
      (some->> (active-row ds context name) (row->secret context)))))

(defn active-secrets
  "Every secret of `context` with an active version, as metadata, by name.
  skilj's `list_active_secrets`."
  [engine context]
  (let [ds (:ds engine)]
    (if-not (context-exists? ds context)
      []
      (mapv #(row->secret context %)
            (db/query ds [(str "SELECT " version-columns " FROM " (db/schema-ident context) ".secret_versions"
                               " WHERE status = 'active' ORDER BY name")])))))

(defn active-secret-grants
  "The active grants of `context` naming the Role `grantee-role-id`, which a
  fetch by that Role consults. skilj's `list_active_secret_grants_for_grantee`."
  [engine context grantee-role-id]
  (let [ds (:ds engine)]
    (if-not (context-exists? ds context)
      []
      (mapv #(row->grant context %)
            (db/query ds [(str "SELECT id, name, grantee_role_id, status, created_at, revoked_at FROM "
                               (db/schema-ident context) ".secret_grants WHERE grantee_role_id = ? AND status = 'active'")
                          grantee-role-id])))))

;; --- lifecycle ---------------------------------------------------------------

(defn- key-service! [engine]
  (or (:key-service engine)
      (throw (ex-info "secrets are sealed under data keys, but no key provider was configured (SkiljBuilder::key_provider)"
                      {:skilj/error :encryption-master-key-not-configured}))))

(defn lock-secret!
  "Takes the transaction-scoped advisory lock skilj takes for every change of
  one secret (`acquire_secret_lock`), so changes of it serialize across
  instances of either runtime."
  [tx context name]
  (db/query-one tx ["SELECT pg_advisory_xact_lock(hashtext(?)::bigint) AS locked"
                    (str "skilj-secret:" context ":" name)]))

(defn- destroy-version-key!
  "skilj's `destroy_encryption_key_on` for a version's data key, in the
  transaction that ends the version."
  [tx context name version now]
  (let [[{n :next.jdbc/update-count}]
        (db/execute! tx [(str "UPDATE " (db/schema-ident context) ".encryption_keys"
                              " SET status = 'destroyed', destroyed_at = ?, wrapped_key = NULL, wrap_nonce = NULL"
                              " WHERE subject_key = ? AND subject_value = ? AND status = 'active'")
                         now subject-key (subject-value name version)])]
    (when (zero? n)
      (throw (ex-info (errors/message :encryption-key-not-active) {:skilj/error :encryption-key-not-active})))))

(defn- ->offset-date-time ^OffsetDateTime [t]
  (cond
    (nil? t) nil
    (instance? OffsetDateTime t) t
    (instance? Instant t) (OffsetDateTime/ofInstant t ZoneOffset/UTC)
    (instance? ZonedDateTime t) (.toOffsetDateTime ^ZonedDateTime t)
    (instance? Date t) (OffsetDateTime/ofInstant (.toInstant ^Date t) ZoneOffset/UTC)
    :else (throw (IllegalArgumentException. (str "not a point in time: " (pr-str t))))))

(defn put-secret-value!
  "Stores `value` (a `SecretValue`) as the next version of the secret `name`
  in `context`, and returns its metadata - skilj's `put_secret_value`. The
  version before it, if active, is rotated and its data key destroyed in
  the same transaction. `opts`: `:expires-at` (an Instant or
  OffsetDateTime), when the version should be refreshed. Throws
  `:secret-name-invalid`, `:unknown-bounded-context`, or
  `:bounded-context-changed` when the bounded context was deleted or
  created again meanwhile."
  ([engine context name value] (put-secret-value! engine context name value {}))
  ([engine context name value {:keys [expires-at]}]
   (check-name! name)
   (when-not (secret-value? value)
     (throw (IllegalArgumentException. "a secret is stored from a SecretValue (skilj.secrets/secret-value)")))
   (let [ks (key-service! engine)
         ds (:ds engine)
         expires-at (->offset-date-time expires-at)
         generation (enc/generation ds context)
         schema (db/schema-ident context)
         now (ids/now)]
     (jdbc/with-transaction [tx ds]
       (enc/lock-generation! tx context generation)
       (lock-secret! tx context name)
       (when-let [old (active-row tx context name " FOR UPDATE")]
         (db/execute! tx [(str "UPDATE " schema ".secret_versions SET status = 'rotated', rotated_at = ? WHERE id = ?")
                          now (:id old)])
         (destroy-version-key! tx context name (:version old) now))
       (let [version (:version (db/query-one tx [(str "SELECT COALESCE(MAX(version), 0) + 1 AS version FROM " schema
                                                      ".secret_versions WHERE name = ?")
                                                 name]))
             {:keys [id data-key]} (enc/provision-in! ks tx generation context subject-key (subject-value name version))]
         (row->secret context
                      (db/query-one tx [(str "INSERT INTO " schema ".secret_versions"
                                             " (name, version, ciphertext, encryption_key_id, status, expires_at, created_at)"
                                             " VALUES (?, ?, ?, ?, 'active', CAST(? AS timestamptz), ?)"
                                             " RETURNING " version-columns)
                                        name version (seal-value data-key value) id expires-at now])))))))

(defn revoke-secret!
  "Ends the active version of the secret `name` in `context` for good and
  destroys its data key - skilj's `revoke_secret`. Returns the revoked
  version's metadata. Throws `:secret-not-active` when it has none, and as
  `put-secret-value!` does."
  [engine context name]
  (check-name! name)
  (let [ds (:ds engine)
        generation (enc/generation ds context)
        now (ids/now)]
    (jdbc/with-transaction [tx ds]
      (enc/lock-generation! tx context generation)
      (lock-secret! tx context name)
      (let [row (or (active-row tx context name " FOR UPDATE")
                    (fail :secret-not-active {"name" name} {:name name}))]
        (db/execute! tx [(str "UPDATE " (db/schema-ident context) ".secret_versions"
                              " SET status = 'revoked', revoked_at = ? WHERE id = ?")
                         now (:id row)])
        (destroy-version-key! tx context name (:version row) now)
        (row->secret context (assoc row :status "revoked" :revoked_at now))))))

(defn grant-secret-access!
  "Lets the Role `grantee-role-id` fetch the secret `name` of `context` -
  skilj's `grant_secret_access`. The secret needn't exist yet. Returns the
  grant. Throws `:unknown-bounded-context`, `:secret-name-invalid` or
  `:secret-grantee-invalid`; a Role that doesn't exist fails on the
  database's foreign key."
  [engine context name grantee-role-id]
  (let [ds (:ds engine)]
    (require-context! ds context)
    (check-name! name)
    (when (or (not (string? grantee-role-id)) (= "" grantee-role-id))
      (fail :secret-grantee-invalid {}))
    (let [now (ids/now)
          id (ids/token-id)]
      (db/execute! ds [(str "INSERT INTO " (db/schema-ident context) ".secret_grants"
                            " (id, name, grantee_role_id, status, created_at) VALUES (?, ?, ?, 'active', ?)")
                       id name grantee-role-id now])
      (row->grant context {:id id :name name :grantee_role_id grantee-role-id :status "active" :created_at now}))))

(defn revoke-secret-access!
  "Ends every active grant of the secret `name` of `context` to the Role
  `grantee-role-id`, and returns how many there were; none isn't an error.
  skilj's `revoke_secret_access`."
  [engine context name grantee-role-id]
  (let [[{n :next.jdbc/update-count}]
        (db/execute! (:ds engine) [(str "UPDATE " (db/schema-ident context) ".secret_grants"
                                        " SET status = 'revoked', revoked_at = ?"
                                        " WHERE name = ? AND grantee_role_id = ? AND status = 'active'")
                                   (ids/now) name grantee-role-id])]
    n))

(defn fetch-secret-value!
  "The value of the active version of the secret `name` in `context`, as a
  `SecretValue`, for the Role `caller-role-id` holding a grant for it -
  skilj's `fetch_secret_value`. The grant is checked first: without one,
  `:secret-access-not-granted`, whether the secret exists or not. Then
  `:secret-not-active` when it has no active version (or its key is gone).
  The fetch is recorded on the version (`:last-read-at`, `:last-read-by`).
  An expired version is still answered."
  [engine context name caller-role-id]
  (check-name! name)
  (let [ks (key-service! engine)
        ds (:ds engine)]
    (require-context! ds context)
    (when-not (some #(and (= name (:name %)) (= caller-role-id (:grantee-role-id %)) (= :active (:status %)))
                    (active-secret-grants engine context caller-role-id))
      (fail :secret-access-not-granted {"name" name} {:name name}))
    (let [row (or (db/query-one ds [(str "SELECT id, version, ciphertext FROM " (db/schema-ident context)
                                         ".secret_versions WHERE name = ? AND status = 'active'")
                                    name])
                  (fail :secret-not-active {"name" name} {:name name}))
          data-key (or (enc/active-data-key ks ds context subject-key (subject-value name (:version row)))
                       (fail :secret-not-active {"name" name} {:name name}))
          value (open-value data-key (:ciphertext row))]
      (db/execute! ds [(str "UPDATE " (db/schema-ident context) ".secret_versions"
                            " SET last_read_at = ?, last_read_by = ? WHERE id = ?")
                       (ids/now) caller-role-id (:id row)])
      value)))

(defn- ->instant ^Instant [t]
  (.toInstant (->offset-date-time t)))

(defn secret-needs-refresh?
  "Whether the active version `secret` (metadata, as these functions return
  it) is due for a refresh at `now`: once `now` is within `lead-time` (a
  java.time.Duration) of its `:expires-at` - skilj's `secret_needs_refresh`.
  Pick a lead time that covers the polling interval and the refresh itself;
  Duration/ZERO says only once expired. A version that doesn't expire, or
  isn't active, never is."
  [secret now ^Duration lead-time]
  (boolean
   (and (= :active (:status secret))
        (:expires-at secret)
        (<= (.compareTo (Duration/between (->instant now) (->instant (:expires-at secret))) lead-time) 0))))
