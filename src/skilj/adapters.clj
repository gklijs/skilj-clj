(ns skilj.adapters
  "Events created by an adapter holding an access token rather than by a
  command - skilj's CreateExternalEvent, CreateExternalEventBatch and
  CreateDirectEvent.

  An external event carries the message it came from (`source-content`, and
  optionally `source-context`), and may say how to recognise a redelivery of
  it, one of two ways:

  - `:dedupe {:partition-key .. :sequence ..}` - the message's partition and
    its position in it, for a source that replays a partition in order
    (Kafka and its kin). One watermark per adapter and partition: a message
    at or below it is a redelivery.
  - `:idempotency-key` - a key naming the message, for a source that
    redelivers one message after later ones (NATS JetStream, AMQP).

  A redelivery writes nothing and is answered `:redelivered`. The watermarks
  and keys are skilj's rows (`external_message_cursors`,
  `external_message_keys`), so redeliveries are recognised across Rust and
  Clojure instances alike.

  The token decides the event type. Its id is the events' client id, and a
  token with a scope may only create events of that owner.

  Commands are triggered through a command token the same way
  (AuthoriseCommandTrigger): the token decides the command type, its id is
  the command's client id, and its scope confines whose commands it may
  trigger."
  (:require [next.jdbc :as jdbc]
            [skilj.blind :as blind]
            [skilj.blobs :as blobs]
            [skilj.db :as db]
            [skilj.encryption :as enc]
            [skilj.payload-limits :as pl]
            [skilj.events :as events]
            [skilj.ids :as ids]
            [skilj.json :as json]
            [skilj.projections :as projections]
            [skilj.query :as q]
            [skilj.schema :as schema]
            [skilj.tokens :as tokens])
  (:import (java.sql Connection Savepoint)))

(def default-max-items-per-batch
  "skilj's `config.max_items_per_batch` default."
  100)

(defn- fail [error msg & [data]]
  (throw (ex-info msg (assoc data :skilj/error error))))

(def ^:private creation
  {:external-event {:origin "external_triggered" :flag :external_creation_allowed
                    :refusal :external-creation-not-allowed :what "external creation"}
   :direct-creation {:origin "directly_created" :flag :direct_creation_allowed
                     :refusal :direct-creation-not-allowed :what "direct creation"}})

(declare token-adapter)

(defn adapter
  "The token `credential` (`<id>.<secret>`) authenticates as, with its event
  type's row and its bounded context's status; it must be a token of `kind`.
  Throws `:invalid-credential` or `:wrong-token-kind`."
  [connectable credential kind]
  (token-adapter connectable
                 (or (tokens/authenticate connectable credential)
                     (fail :invalid-credential "the credential doesn't name an access token"))
                 kind))

(defn token-adapter
  "`adapter` for a token already found (`skilj.tokens/token`)."
  [connectable token kind]
  (let [_ (when-not (= kind (:kind token))
            (fail :wrong-token-kind (str "access token " (:id token) " is a " (name (:kind token))
                                         " token, not a " (name kind) " token")
                  {:token (:id token)}))
        context (:bounded-context token)
        row (db/query-one connectable
                          [(str "SELECT t.name, t.schema, t.schema_version, t.owner_tag_key,"
                                " t.tag_mappings::text AS tag_mappings,"
                                " t.sensitive_fields::text AS sensitive_fields,"
                                " t.private_fields::text AS private_fields, t.blob_fields::text AS blob_fields,"
                                " t.external_creation_allowed, t.direct_creation_allowed,"
                                " (SELECT status FROM bounded_contexts WHERE name = ?) AS context_status"
                                " FROM " (db/schema-ident context) ".event_types t WHERE t.name = ?")
                           context (:event-type token)])]
    (assoc token :event-type-row row)))

(defn- check-dedupe! [{:keys [dedupe idempotency-key]}]
  (when dedupe
    (when-not (and (map? dedupe) (string? (:partition-key dedupe)) (integer? (:sequence dedupe)))
      (fail :malformed-dedupe ":dedupe needs a string :partition-key and an integer :sequence, together")))
  (when (and dedupe idempotency-key)
    (fail :malformed-dedupe "name either :dedupe or :idempotency-key, not both"))
  (when-not (or (nil? idempotency-key) (string? idempotency-key))
    (fail :malformed-dedupe ":idempotency-key is a string")))

(defn- prepare
  "The checks CreateExternalEvent and CreateDirectEvent make before any lock,
  in the spec's order, and the keys of the subjects its sensitive fields
  name. Returns what the write needs."
  [ds {:keys [key-service blind-index]} {:keys [kind status event-type-row scope] :as token} payload
   {:keys [correlation-id causation-id source-content source-context] :as item}]
  (let [{:keys [flag refusal what]} (creation kind)
        row event-type-row]
    (when-not (= :active status)
      (fail :token-not-active (str "access token " (:id token) " is revoked") {:token (:id token)}))
    (when-not (and row (get row flag))
      (fail refusal (str "event type " (:event-type token) " doesn't allow " what)
            {:event-type (:event-type token)}))
    (when-not (= "active" (:context_status row))
      (fail :bounded-context-archived (str "bounded context " (:bounded-context token) " is archived")
            {:bounded-context (:bounded-context token)}))
    (when (= :external-event kind)
      (when-not (string? source-content)
        (fail :invalid-request "an external event needs its :source-content, a string"))
      (when-not (or (nil? source-context) (string? source-context))
        (fail :invalid-request ":source-context is a string")))
    (check-dedupe! item)
    (let [payload-json (json/write-str payload)]
      (when-let [errs (seq (schema/errors (:schema row) payload-json))]
        (fail :invalid-event-payload (str "payload of " (:name row) " doesn't match its schema: " (first errs))
              {:event-type (:name row) :errors (vec errs)}))
      (ids/check-correlation-ids! correlation-id causation-id)
      (let [context (:bounded-context token)
            blinder (blind/blinder blind-index context)
            derive #(q/derive-tags (mapv q/json->mapping (json/read-str (:tag_mappings row)))
                                   (json/read-str payload-json) blinder context)
            tags (derive)]
        (when (and scope (:owner_tag_key row)
                   (not-any? #(and (= (:owner_tag_key row) (:key %)) (= scope (:value %))) tags))
          (fail :grant-scope-mismatch (str "access token " (:id token) " may only create events of owner "
                                           scope)
                {:token (:id token) :scope scope}))
        (let [fields (enc/sensitive-fields (:sensitive_fields row))]
          {:payload-json payload-json :tags tags :item item :fields fields
           ;; Blind tags are derived again under the lock, at the generation
           ;; stored then (docs/architecture.md §209).
           :rederive (when blinder (fn [tx] (blind/refresh-generations! tx blind-index context) (derive)))
           :keys (enc/resolve-keys! key-service ds (:bounded-context token) fields (json/read-str payload-json))
           :generation (when (seq fields) (enc/generation ds (:bounded-context token)))})))))

(defn- redelivery
  "The answer to a redelivery, or nil when the item isn't one. Read in the
  writing transaction, so it sees what earlier items of a batch recorded."
  [tx schema token {:keys [dedupe idempotency-key]}]
  (cond
    dedupe
    (when-let [w (:last_sequence (db/query-one tx [(str "SELECT last_sequence FROM " schema
                                                        ".external_message_cursors"
                                                        " WHERE adapter_id = ? AND partition_key = ?")
                                                   (:id token) (:partition-key dedupe)]))]
      (when (<= (:sequence dedupe) w) {:outcome :redelivered :sequence nil}))

    idempotency-key
    (when-let [row (db/query-one tx [(str "SELECT event_sequence FROM " schema ".external_message_keys"
                                          " WHERE adapter_id = ? AND message_key = ?")
                                     (:id token) idempotency-key])]
      {:outcome :redelivered :sequence (:event_sequence row)})))

(defn- write!
  "Writes one prepared event at `sequence` under the held sequence lock -
  or answers a redelivery, writing nothing. Returns the outcome."
  [tx {:keys [bounded-context kind event-type-row] :as token} {:keys [payload-json tags item fields keys generation rederive]}
   sequence sync-projections payload-limits]
  (let [schema (db/schema-ident bounded-context)
        tags (if rederive (rederive tx) tags)
        {:keys [correlation-id causation-id source-content source-context dedupe idempotency-key]} item]
    (or (redelivery tx schema token item)
        (let [now (ids/now)
              {protected :payload key-ids :key-ids} (enc/protect fields (json/read-str payload-json) keys)
              _ (when (seq key-ids) (enc/lock-generation! tx bounded-context generation))
              payload-json (if (seq fields) (json/write-str protected) payload-json)
              e {:bounded-context bounded-context
                 :sequence sequence
                 :event-type (:name event-type-row)
                 :payload (json/read-keywordized payload-json)
                 :payload-json payload-json
                 :tags tags
                 :metadata {:type (:name event-type-row) :version (:schema_version event-type-row)
                            :client-id (:id token) :created-at (.toInstant now)
                            :correlation-id (or (ids/present correlation-id) (ids/token-id))
                            :causation-id (ids/present causation-id)}
                 :origin (cond-> {:kind (:origin (creation kind))}
                           ;; skilj's `protect_source_content`: the raw message of a type
                           ;; that protects fields would bypass the protection.
                           (= :external-event kind) (assoc :source-content
                                                           (if (or (seq fields)
                                                                   (seq (json/read-str (or (:private_fields event-type-row) "[]")))
                                                                   (blobs/subject-encrypted? (blobs/fields-of (:blob_fields event-type-row))))
                                                             "[redacted]"
                                                             source-content))
                           source-context (assoc :source-context source-context))}]
          ;; As stored, after encryption (docs/architecture.md §238).
          (pl/check-event! (pl/for-context (or payload-limits (pl/base {})) tx bounded-context) bounded-context e)
          (let [claims (blobs/claims (blobs/fields-of (:blob_fields event-type-row)) payload-json sequence)]
            (blobs/check-claims! tx bounded-context claims)
            (db/execute! tx [(str "UPDATE " schema ".sequence SET next_value = ?") sequence])
            (events/insert-event! tx bounded-context e)
            (blobs/record-claims! tx bounded-context claims nil now))
          (enc/link-keys! tx bounded-context "event_encryption_keys" "event_sequence" sequence key-ids)
          (projections/fold-into-sync-projections!
           tx bounded-context sync-projections (projections/sync-projection-names tx bounded-context) e)
          (cond
            dedupe
            (db/execute! tx [(str "INSERT INTO " schema ".external_message_cursors (adapter_id, partition_key,"
                                  " last_sequence, updated_at) VALUES (?, ?, ?, ?)"
                                  " ON CONFLICT (adapter_id, partition_key) DO UPDATE"
                                  " SET last_sequence = EXCLUDED.last_sequence, updated_at = EXCLUDED.updated_at")
                             (:id token) (:partition-key dedupe) (:sequence dedupe) now])
            idempotency-key
            (db/execute! tx [(str "INSERT INTO " schema ".external_message_keys (adapter_id, message_key,"
                                  " event_sequence, created_at) VALUES (?, ?, ?, ?)")
                             (:id token) idempotency-key sequence now]))
          {:outcome :created :event e}))))

(defn- lock-sequence! [tx context]
  (:next_value (db/query-one tx [(str "SELECT next_value FROM " (db/schema-ident context)
                                      ".sequence FOR UPDATE")])))

(defn- notify! [ds token outcomes instance-id]
  (when-let [sequences (seq (keep #(get-in % [:event :sequence]) outcomes))]
    (try (events/notify-appended! ds (:bounded-context token) sequences instance-id)
         (catch Exception _ nil))))

(declare create-as!)

(defn create!
  "Creates one event through the token `credential` of `kind`
  (`:external-event` or `:direct-creation`). `item`: `:payload`, and
  `:correlation-id`, `:causation-id`; for an external event also
  `:source-content`, `:source-context`, and `:dedupe` or `:idempotency-key`.
  `opts`: `:sync-projections` (the declared ones by name), `:instance-id`.

  Returns `{:outcome :created :event ..}` or `{:outcome :redelivered
  :sequence ..}` (the sequence when an idempotency key recognised it, nil for
  a watermark). Throws ex-info with `:skilj/error` when it is refused."
  [ds credential kind item opts]
  (create-as! ds (adapter ds credential kind) item opts))

(defn create-as!
  "`create!` through a token already authenticated (`token-adapter`) - how a
  parked delivery is redriven."
  [ds token {:keys [payload] :as item} {:keys [sync-projections instance-id key-service payload-limits] :as opts
                                        :or {instance-id ""}}]
  (let [prepared (prepare ds opts token payload item)
        outcome (jdbc/with-transaction [tx ds]
                  (write! tx token prepared (inc (lock-sequence! tx (:bounded-context token)))
                          sync-projections payload-limits))]
    (notify! ds token [outcome] instance-id)
    outcome))

(defn- failure [^Exception e]
  {:outcome :failed
   :error (or (:skilj/error (ex-data e)) :failed)
   :message (.getMessage e)
   :data (ex-data e)})

(defn create-batch!
  "Creates external events through one token - skilj's
  CreateExternalEventBatch: each item (as `create!` takes it) gets the
  outcome it would get sent alone right after the one before it, in order.
  An item that fails is `{:outcome :failed :error .. :message ..}` and undone
  alone; with `:stop-at-first-failure`, every item after it is `{:outcome
  :not-processed}`. A redelivery isn't a failure. More than
  `:max-items-per-batch` items (default 100) are refused whole.

  One transaction takes the sequence lock once and commits once; an error
  taking the lock or committing is thrown, and then nothing is written."
  [ds credential items {:keys [stop-at-first-failure max-items-per-batch sync-projections instance-id key-service
                               payload-limits] :as opts
                        :or {max-items-per-batch default-max-items-per-batch instance-id ""}}]
  (when (> (count items) max-items-per-batch)
    (fail :too-many-items (str "a batch takes at most " max-items-per-batch " items")
          {:max-items-per-batch max-items-per-batch :items (count items)}))
  (if (empty? items)
    []
    (let [token (adapter ds credential :external-event)
          ;; Every item's checks before the lock, as skilj makes them.
          prepared (loop [[item & more] items failed? false acc []]
                     (if (nil? item)
                       acc
                       (if (and failed? stop-at-first-failure)
                         (recur more true (conj acc {:outcome :not-processed}))
                         (let [p (try {:prepared (prepare ds opts token (:payload item) item)}
                                      (catch clojure.lang.ExceptionInfo e (failure e)))]
                           (recur more (or failed? (= :failed (:outcome p))) (conj acc p))))))
          outcomes
          (jdbc/with-transaction [tx ds]
            (let [^Connection conn tx]
              (loop [[p & more] prepared sequence (lock-sequence! tx (:bounded-context token))
                     failed? false acc []]
                (cond
                  (nil? p) acc
                  (not (:prepared p)) (recur more sequence (or failed? (= :failed (:outcome p))) (conj acc p))
                  (and failed? stop-at-first-failure) (recur more sequence true (conj acc {:outcome :not-processed}))
                  :else
                  (let [^Savepoint sp (.setSavepoint conn)
                        outcome (try (write! tx token (:prepared p) (inc sequence) sync-projections payload-limits)
                                     (catch Exception e
                                       (.rollback conn sp)
                                       (failure e)))]
                    (when-not (= :failed (:outcome outcome)) (.releaseSavepoint conn sp))
                    (recur more (if (= :created (:outcome outcome)) (inc sequence) sequence)
                           (or failed? (= :failed (:outcome outcome))) (conj acc outcome)))))))]
      (notify! ds token outcomes instance-id)
      outcomes)))

;; --- commands triggered through a command token --------------------------------

(declare check-command-token)

(defn command-token
  "The command token `credential` authenticates as, checked as skilj's
  AuthoriseCommandTrigger checks it before the payload: active, and for a
  command type that allows triggering. Returns the token."
  [connectable credential]
  (check-command-token connectable (or (tokens/authenticate connectable credential)
                                       (fail :invalid-credential "the credential doesn't name an access token"))))

(defn check-command-token
  "`command-token`'s checks of a token already found."
  [connectable token]
  (let [_ (when-not (= :command (:kind token))
            (fail :wrong-token-kind (str "access token " (:id token) " is a " (name (:kind token))
                                         " token, not a command token")
                  {:token (:id token)}))
        _ (when-not (= :active (:status token))
            (fail :token-not-active (str "access token " (:id token) " is revoked") {:token (:id token)}))
        row (db/query-one connectable [(str "SELECT rest_trigger_allowed FROM "
                                            (db/schema-ident (:bounded-context token))
                                            ".command_types WHERE name = ?")
                                       (:command-type token)])]
    (when-not (:rest_trigger_allowed row)
      (fail :rest-trigger-not-allowed (str "command type " (:command-type token) " can't be triggered")
            {:command-type (:command-type token)}))
    token))

(defn owner-scope-check
  "The `:authorise` a trigger passes to `skilj.commands/submit!`: a token
  with a scope may only trigger commands of that owner, when the command type
  declares an owner tag key."
  [{:keys [id scope]}]
  (fn [{:keys [ct tags]}]
    (let [owner-key (:owner_tag_key ct)]
      (when (and scope owner-key (not-any? #(and (= owner-key (:key %)) (= scope (:value %))) tags))
        (fail :grant-scope-mismatch (str "access token " id " may only trigger commands of owner " scope)
              {:token id :scope scope})))))

(defn batch
  "Processes `items` one by one with `process`, in order - a batch is a way
  to send them, not a transaction. A refusal (ex-info with `:skilj/error`)
  is that item's `{:outcome :failed :error .. :message ..}`; with
  `stop-at-first-failure`, every item after it is `{:outcome
  :not-processed}`. A rejection is an answer, not a failure. More than
  `max-items` items are refused whole."
  [items max-items stop-at-first-failure process]
  (when (> (count items) max-items)
    (fail :too-many-items (str "a batch takes at most " max-items " items")
          {:max-items-per-batch max-items :items (count items)}))
  (loop [[item & more :as todo] items failed? false acc []]
    (cond
      (empty? todo) acc
      (and failed? stop-at-first-failure) (recur more true (conj acc {:outcome :not-processed}))
      :else (let [outcome (try (process item) (catch clojure.lang.ExceptionInfo e (failure e)))]
              (recur more (or failed? (= :failed (:outcome outcome))) (conj acc outcome))))))
