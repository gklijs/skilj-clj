(ns skilj.tokens
  "Access tokens - skilj's REST credentials, one per type and capability:

  - `:external-event`  submit external events of one event type
  - `:direct-creation` create events of one event type directly
  - `:event-read`      read events of one event type
  - `:command`         trigger commands of one command type

  The rows are skilj's: `access_tokens` in the bounded context's schema,
  plus `access_token_index`, which says which context holds a token. A token
  minted here works against a skilj (Rust) server, and the other way round.
  Its credential is `<id>.<secret>`. The secret is 64 random hex characters,
  shown once and stored only as the base64 of its SHA-256, as skilj stores it.

  skilj mints and revokes through an admin grant on the bounded context. In
  process there is no grant, so this acts as an unscoped admin would: any
  scope may be named, and any token of the context may be revoked."
  (:require [next.jdbc :as jdbc]
            [skilj.db :as db]
            [skilj.ids :as ids])
  (:import (java.security MessageDigest SecureRandom)
           (java.time Instant OffsetDateTime ZoneOffset)
           (java.util Base64)))

(def ^:private kinds
  {:external-event "external_event" :direct-creation "direct_creation"
   :event-read "event_read" :command "command"})

(def ^:private kind-keys (into {} (map (fn [[k v]] [v k])) kinds))

(def ^:private start-positions
  {:beginning "beginning" :latest "latest" :at-sequence "at_sequence" :at-time "at_time"})

(def ^:private start-position-keys (into {} (map (fn [[k v]] [v k])) start-positions))

(def ^:private random (SecureRandom.))

(defn generate-secret
  "A fresh token secret: 32 random bytes as 64 lowercase hex characters, as
  skilj's `generate_token_secret` makes them."
  ^String []
  (let [bytes (byte-array 32)]
    (.nextBytes random bytes)
    (apply str (map #(format "%02x" (bit-and % 0xff)) bytes))))

(defn hash-secret
  "How skilj stores a secret: standard, padded base64 of its SHA-256."
  ^String [^String secret]
  (.encodeToString (Base64/getEncoder)
                   (.digest (MessageDigest/getInstance "SHA-256") (.getBytes secret "UTF-8"))))

(defn- fail [error msg data]
  (throw (ex-info msg (assoc data :skilj/error error))))

(defn- row->token [context row]
  (let [kind (kind-keys (:kind row))]
    (cond-> {:id (:id row)
             :kind kind
             :bounded-context context
             :status (keyword (:status row))
             :created-at (db/->instant (:created_at row))
             :scope (:scope row)}
      (= :command kind) (assoc :command-type (:command_type_name row))
      (not= :command kind) (assoc :event-type (:event_type_name row))
      (:revoked_at row) (assoc :revoked-at (db/->instant (:revoked_at row)))
      (= :event-read kind) (assoc :start-from (start-position-keys (:start_from row))
                                  :start-at-sequence (:start_at_sequence row)
                                  :start-at-time (some-> (:start_at_time row) db/->instant)))))

(defn- check-start! [{:keys [start-from start-at-sequence start-at-time]}]
  (let [start-from (or start-from :beginning)]
    (when-not (start-positions start-from)
      (fail :invalid-start-position (str ":start-from must be one of " (vec (keys start-positions)))
            {:start-from start-from}))
    (case start-from
      :at-sequence (when (or (nil? start-at-sequence) start-at-time)
                     (fail :start-at-sequence-mismatch
                           ":start-from :at-sequence needs :start-at-sequence and no :start-at-time" {}))
      :at-time (when (or (nil? start-at-time) start-at-sequence)
                 (fail :start-at-time-mismatch
                       ":start-from :at-time needs :start-at-time and no :start-at-sequence" {}))
      (when (or start-at-sequence start-at-time)
        (fail :start-at-value-not-allowed
              (str ":start-from " start-from " takes no :start-at-sequence or :start-at-time") {})))
    start-from))

(defn create!
  "Mints an active token of `kind` for the type `type-name` in `context` -
  skilj's CreateExternalEventToken, CreateDirectCreationToken,
  CreateCommandToken and CreateEventReadToken. `opts`: `:scope` (the owner
  the token is confined to, nil for none), and for `:event-read` tokens
  `:start-from` (`:beginning`, the default, `:latest`, `:at-sequence` with
  `:start-at-sequence`, or `:at-time` with `:start-at-time`, an Instant).

  Returns the token with its `:secret` and `:credential` (`<id>.<secret>`),
  the only time either is available."
  [ds context kind type-name {:keys [scope start-at-sequence start-at-time] :as opts}]
  (when-not (kinds kind)
    (fail :invalid-token-kind (str "token kind must be one of " (vec (keys kinds))) {:kind kind}))
  (when-not (or (nil? scope) (string? scope))
    (fail :invalid-scope "a token's :scope is a string or nil" {:scope scope}))
  (let [start-from (when (= :event-read kind) (check-start! opts))
        _ (when (and (not= :event-read kind) (or (:start-from opts) start-at-sequence start-at-time))
            (fail :start-at-value-not-allowed "only an :event-read token takes a start position" {}))
        s (db/schema-ident context)
        command? (= :command kind)
        id (ids/token-id)
        secret (generate-secret)
        now (ids/now)]
    (jdbc/with-transaction [tx ds]
      (when-not (db/query-one tx ["SELECT 1 FROM bounded_contexts WHERE name = ?" context])
        (fail :unknown-bounded-context (str "no bounded context " context) {:bounded-context context}))
      (when-not (db/query-one tx [(str "SELECT 1 FROM " s (if command? ".command_types" ".event_types")
                                       " WHERE name = ?") type-name])
        (fail (if command? :unregistered-command-type :unregistered-event-type)
              (str (if command? "command" "event") " type " type-name " isn't registered in " context)
              {(if command? :command-type :event-type) type-name}))
      (db/execute! tx [(str "INSERT INTO " s ".access_tokens (id, kind, secret, status, created_at,"
                            " event_type_name, command_type_name, scope, start_from, start_at_sequence,"
                            " start_at_time) VALUES (?, ?, ?, 'active', ?, ?, ?, ?, ?, ?, ?)")
                       id (kinds kind) (hash-secret secret) now
                       (when-not command? type-name) (when command? type-name) scope
                       (start-positions (or start-from :beginning)) start-at-sequence
                       (some-> ^Instant start-at-time (OffsetDateTime/ofInstant ZoneOffset/UTC))])
      (db/execute! tx ["INSERT INTO access_token_index (id, bounded_context) VALUES (?, ?)" id context]))
    (cond-> {:id id
             :secret secret
             :credential (str id "." secret)
             :kind kind
             :bounded-context context
             :status :active
             :created-at (.toInstant now)
             :scope scope}
      command? (assoc :command-type type-name)
      (not command?) (assoc :event-type type-name)
      start-from (assoc :start-from start-from :start-at-sequence start-at-sequence
                        :start-at-time start-at-time))))

(defn- context-of [connectable id]
  (:bounded_context (db/query-one connectable ["SELECT bounded_context FROM access_token_index WHERE id = ?"
                                               id])))

(defn- token-row [connectable context id lock?]
  (db/query-one connectable [(str "SELECT * FROM " (db/schema-ident context) ".access_tokens WHERE id = ?"
                                  (when lock? " FOR UPDATE"))
                             id]))

(defn token
  "The token `id` (without its secret), or nil."
  [connectable id]
  (when-let [context (context-of connectable id)]
    (some->> (token-row connectable context id false) (row->token context))))

(defn tokens
  "Every token of `context` (without secrets), oldest first."
  [connectable context]
  (mapv #(row->token context %)
        (db/query connectable [(str "SELECT * FROM " (db/schema-ident context)
                                    ".access_tokens ORDER BY created_at, id")])))

(defn revoke!
  "Revokes the active token `id` - skilj's RevokeToken. Returns the revoked
  token. Throws with `:unknown-token`, or `:token-not-active` when it is
  already revoked."
  [ds id]
  (jdbc/with-transaction [tx ds]
    (let [context (context-of tx id)
          row (when context (token-row tx context id true))]
      (when-not row (fail :unknown-token (str "no access token " id) {:token id}))
      (when-not (= "active" (:status row))
        (fail :token-not-active (str "access token " id " is already revoked") {:token id}))
      (let [now (ids/now)]
        (db/execute! tx [(str "UPDATE " (db/schema-ident context) ".access_tokens"
                              " SET status = 'revoked', revoked_at = ? WHERE id = ?") now id])
        (row->token context (assoc row :status "revoked" :revoked_at now))))))

(defn- secret-matches?
  "skilj's `secret_matches`: a comparison whose time depends only on the
  lengths."
  [^String presented ^String actual]
  (MessageDigest/isEqual (.getBytes presented "UTF-8") (.getBytes actual "UTF-8")))

(defn authenticate
  "The token a presented credential (`<id>.<secret>`) belongs to, when the
  secret matches - active or revoked; nil otherwise."
  [connectable credential]
  (when-let [[_ id secret] (and (string? credential) (re-matches #"([^.]+)\.(.+)" credential))]
    (when-let [context (context-of connectable id)]
      (when-let [row (token-row connectable context id false)]
        (when (secret-matches? (hash-secret secret) (:secret row))
          (row->token context row))))))
