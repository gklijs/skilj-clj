(ns skilj.commands
  "Submitting a command - skilj's `submit_command`, writing the same rows.

  1. Derive the command's consistency tags and query from its payload.
  2. Read the events the query selects and decide, without a lock.
  3. Lock the bounded context's `sequence` row. If an event matching the
     query was committed after the read, read again and decide again: that
     is the Dynamic Consistency Boundary at work.
  4. Insert the command and its events with the next gapless sequences, fold
     them into the sync projections, record the idempotency key, commit, and
     send `skilj_events` notifications."
  (:require [clojure.tools.logging :as log]
            [next.jdbc :as jdbc]
            [skilj.db :as db]
            [skilj.approvals :as approvals]
            [skilj.blind :as blind]
            [skilj.blobs :as blobs]
            [skilj.encryption :as enc]
            [skilj.payload-limits :as pl]
            [skilj.events :as events]
            [skilj.ids :as ids]
            [skilj.json :as json]
            [skilj.projections :as projections]
            [skilj.query :as q]
            [skilj.registry :as registry]
            [skilj.schema :as schema]
            [skilj.slow-commands :as slow]
            [skilj.snapshots :as snapshots]
            [skilj.stances :as stances]))

;; --- decisions --------------------------------------------------------------

(defn event
  "An event a decision appends."
  [event-type payload]
  {:event-type event-type :payload payload})

(defn accept
  "An accepting decision appending `events` (none is fine)."
  [& events]
  {:accepted (vec events)})

(defn reject
  "A rejecting decision: nothing is written. `kind` is a stable machine
  readable code, `reason` a message."
  [kind reason]
  {:rejected {:kind kind :reason reason}})

(defn- check-decision [d command-type]
  (cond
    (and (map? d) (vector? (:accepted d))) d
    (and (map? d) (sequential? (:accepted d))) (update d :accepted vec)
    (and (map? d) (map? (:rejected d))) d
    :else (throw (ex-info (str "decide of " command-type " returned neither (accept ...) nor (reject ...)")
                          {:skilj/error :invalid-decision :decision d}))))

;; --- helpers ------------------------------------------------------------------

(defn- fail [error msg data]
  (throw (ex-info msg (assoc data :skilj/error error))))

(defn- validate! [error what schema-text payload-json]
  (when-let [errs (seq (schema/errors schema-text payload-json))]
    (fail error (str what " doesn't match its schema: " (first errs)) {:errors (vec errs)})))

(defn- check-writable! [connectable context]
  (let [row (db/query-one connectable ["SELECT status FROM bounded_contexts WHERE name = ?" context])]
    (cond
      (nil? row) (fail :unknown-bounded-context (str "no bounded context " context) {:bounded-context context})
      (not= "active" (:status row)) (fail :bounded-context-archived
                                          (str "bounded context " context " is archived")
                                          {:bounded-context context}))))

(defn- lookup-idempotency-key [tx schema command-type client-id key]
  (some-> (db/query-one tx [(str "SELECT triggered_event_sequences FROM " schema ".idempotency_keys"
                                 " WHERE command_type_name = ? AND client_id = ? AND idempotency_key = ?")
                            command-type client-id key])
          :triggered_event_sequences
          (.getArray)
          (->> (mapv long))))

(defn- read-for-decision
  "The optimistic read: the events the query selects, the position the read
  is complete through, and the states of its snapshot items (see
  `skilj.snapshots/read-query`) - one consistent snapshot of the database."
  [ds context query snapshot-defs]
  (cond
    (or (empty? query) (q/reads-nothing? query))
    {:events [] :covered (events/latest-sequence ds context) :states []}

    (q/has-snapshots? query)
    (jdbc/with-transaction [tx ds {:isolation :repeatable-read :read-only true}]
      (snapshots/read-query tx context snapshot-defs query))

    :else
    (jdbc/with-transaction [tx ds {:isolation :repeatable-read :read-only true}]
      (let [covered (events/latest-sequence tx context)]
        {:covered covered
         :events (events/matching tx context query {:up-to covered})
         :states []}))))

(defn- run-decide
  "Calls decide with the payload, the matching events and the decision
  context: `:now` - the instant the submission is stamped with, the same one
  the command's `created_at` and idempotency row carry - `:bounded-context`,
  `:command-type`, for a query with snapshot items `:snapshots` - their
  states, `{snapshot-name {tag-value state}}` - and for a deadline's command
  `:deadline` (`{:scheduled-at :deadline-at :expired}`, skilj's
  `DeadlineContext`)."
  [decide payload matching states command-type context now & [deadline]]
  (check-decision (decide payload matching (cond-> {:now (.toInstant ^java.time.OffsetDateTime now)
                                                    :bounded-context context
                                                    :command-type command-type}
                                             (seq states) (assoc :snapshots (snapshots/decision-states states))
                                             deadline (assoc :deadline deadline)))
                  command-type))

(defn- with-stances
  "The decision with its retractions and doubts checked against their
  targets under the lock (skilj.stances): rejected when one doesn't hold,
  else each completed with its target's tags."
  [connectable context ct command-tags decision]
  (if (or (:rejected decision)
          (not-any? #(stances/stance-types (:event-type %)) (:accepted decision)))
    decision
    (let [{:keys [rejected specs]} (stances/resolve-stances connectable context (:owner_tag_key ct) command-tags
                                                            (:accepted decision)
                                                            (stances/stance-owners connectable context))]
      (if rejected {:rejected rejected} {:accepted specs}))))

(defn- build-events
  "The decided events as rows to insert: type checked, payload validated,
  tags derived from the stored type's mappings."
  [tx context specs blinder]
  (let [types (registry/event-types tx context (distinct (map :event-type specs)))]
    (mapv (fn [{:keys [event-type payload] :as spec}]
            (let [et (or (get types event-type)
                         (fail :unregistered-event-type
                               (str "event type " event-type " isn't registered in " context)
                               {:event-type event-type}))
                  payload-json (json/write-str payload)
                  parsed (json/read-str payload-json)]
              (validate! :invalid-event-payload (str "payload of " event-type) (:schema et) payload-json)
              {:event-type event-type
               :version (:schema_version et)
               :payload-json payload-json
               :payload (json/read-keywordized payload-json)
               :sensitive-fields (enc/sensitive-fields (:sensitive_fields et))
               :blob-fields (blobs/fields-of (:blob_fields et))
               ;; A retraction or doubt carries its target's tags (skilj.stances).
               :tags (or (:tags spec)
                         (q/derive-tags (mapv q/json->mapping (json/read-str (:tag_mappings et))) parsed
                                        blinder context))}))
          specs)))

(defn- history-for-decide
  "The matching events as decide sees them: sensitive fields decrypted
  (skilj's decision history). The stored copies are what a rejection
  returns."
  [ds context key-service matching]
  (let [types (registry/event-types ds context (distinct (map :event-type matching)))
        fields-of (memoize #(enc/sensitive-fields (:sensitive_fields (get types %))))]
    (enc/decision-history key-service ds context fields-of matching)))

(defn- encrypt-row
  "An event or command payload with its sensitive fields encrypted:
  `{:payload-json .. :key-ids ..}`, provisioning the subjects' keys."
  [key-service ds context fields payload-json]
  (if (empty? fields)
    {:payload-json payload-json :key-ids []}
    (let [parsed (json/read-str payload-json)
          keys (enc/resolve-keys! key-service ds context fields parsed)
          {:keys [payload key-ids]} (enc/protect fields parsed keys)]
      {:payload-json (json/write-str payload) :key-ids key-ids})))

;; --- submit -------------------------------------------------------------------

(defn prepare
  "What a submission of `payload` checks and derives before it reads
  anything - shared by submitting, triggering and dry runs: the bounded
  context is active, the type registered and writable, the ids valid and the
  payload on its schema. Returns the stored type (`:ct`), the `:decide`
  function, the payload (`:payload`, `:payload-json`), its consistency
  `:tags`, its `:consistency-query`, the effective `:query`, the items whose
  events decide is handed (`:decided-on`) and the bounded context's declared
  snapshots (`:snapshot-defs`)."
  [ds context command-type payload definition {:keys [correlation-id causation-id raw-payload blind-index any-status?]}]
  ;; A replay that writes nothing reads an archived context too, as skilj's
  ;; read_command_history does.
  (when-not any-status? (check-writable! ds context))
  (ids/check-correlation-ids! correlation-id causation-id)
  (let [ct (or (registry/command-type ds context command-type)
               (fail :unregistered-command-type
                     (str "command type " command-type " isn't registered in " context)
                     {:command-type command-type}))
        decide (or (:decide definition)
                   (fail :no-decider (str "no decide function for " command-type) {:command-type command-type}))
        ;; A caller's own JSON text (GraphQL's payload argument) is stored as it
        ;; was sent, as skilj stores it; a payload given as data is written as
        ;; skilj writes JSON.
        payload-json (or raw-payload (json/write-str payload))
        _ (validate! :invalid-payload (str "payload of " command-type) (:schema ct) payload-json)
        parsed (json/read-str payload-json)
        blinder (blind/blinder blind-index context)
        tags (q/derive-tags (mapv q/json->mapping (json/read-str (:tag_mappings ct))) parsed blinder context)
        consistency-query (if-let [mappings (:consistency-query definition)]
                            (q/derive-query mappings parsed blinder context)
                            [])]
    {:ct ct
     :parsed parsed
     :blinder blinder
     :decide decide
     :payload-json payload-json
     :payload (json/read-keywordized payload-json)
     :tags tags
     :consistency-query consistency-query
     :query (q/effective-query consistency-query tags)
     :decided-on (q/decided-on consistency-query tags)
     :snapshot-defs (:snapshot-defs definition)}))

(defn read-history
  "The history a command of the stored type `ct` with `payload-json` would be
  decided on, read without deciding and without writing - skilj's
  `read_command_history`, what the debugging MCP server's `command_history`
  and `replay_command` show (docs/architecture.md §262). `definition` is the
  command type's code side, nil when this process doesn't declare it: the
  query is then the default, one item per consistency tag. Doesn't check that
  the bounded context is active. Returns the consistency `:tags`, the
  `:consistency-query` derived from the definition's, the `:matching-events`
  decide is handed and the `:states` of the query's snapshot items."
  [ds context ct payload-json definition blind-index]
  (let [parsed (json/read-str payload-json)
        blinder (blind/blinder blind-index context)
        tags (q/derive-tags (mapv q/json->mapping (json/read-str (:tag_mappings ct))) parsed blinder context)
        consistency-query (if-let [mappings (:consistency-query definition)]
                            (q/derive-query mappings parsed blinder context)
                            [])
        {read-events :events states :states}
        (read-for-decision ds context (q/effective-query consistency-query tags) (:snapshot-defs definition))]
    {:tags tags
     :consistency-query consistency-query
     :matching-events (q/select-matching (q/decided-on consistency-query tags) read-events)
     :states states}))

(defn dry-run
  "What decide would say about the command right now - skilj's DryRunCommand,
  in-process. Nothing is written, no sequence taken and no idempotency key
  looked up. Returns `{:accepted true :events [..]}` with the events it would
  append (type checked, payload validated, tags derived, but no sequence), or
  `{:accepted false :kind .. :reason ..}`; either way with the last 1000
  `:matching-events` decide saw. `opts` as `submit!` takes them; only
  `:authorise`, the ids, `:key-service`, `:blind-index` and `:any-status?` (an
  archived bounded context too) are read."
  [ds context command-type payload definition {:keys [authorise key-service] :as opts}]
  (let [{:keys [decide payload query decided-on snapshot-defs ct tags] :as prepared}
        (prepare ds context command-type payload definition opts)
        _ (when authorise (authorise prepared))
        now (ids/now)
        {read-events :events states :states} (read-for-decision ds context query snapshot-defs)
        matching (q/select-matching decided-on read-events)
        decision (with-stances ds context ct tags
                   (run-decide decide payload (history-for-decide ds context key-service matching) states
                               command-type context now))
        shown (vec (take-last 1000 matching))]
    (if-let [{:keys [kind reason]} (:rejected decision)]
      {:accepted false :kind kind :reason reason :matching-events shown :all-matching-events matching}
      {:accepted true
       :events (mapv #(-> %
                          (select-keys [:event-type :payload :payload-json :tags])
                          (assoc :bounded-context context))
                     (build-events ds context (:accepted decision) (:blinder prepared)))
       :matching-events shown
       :all-matching-events matching})))

(declare submit-decided!)

(defn submit!
  "Submits a command. `definition` is the command type's code side:
  `{:decide (fn [payload matching-events ctx] decision) :consistency-query
  [item-mappings]}`. `opts`: `:client-id` (who submits it), `:correlation-id`,
  `:causation-id`, `:idempotency-key`, `:instance-id`, `:sync-projections`
  (the declared projections by name), `:authorise`, called with what
  `prepare` returns before anything is read, to refuse the submission by
  throwing, and `:slow-warnings`, the engine's `skilj.slow-commands/warnings`
  for the paths skilj warns on (§203). A command type with an approval
  policy is stored as a pending proposal instead of being decided (see
  `skilj.approvals`), unless `:approved` (an approval's own submission).

  Returns `{:outcome :accepted :command {..} :events [..]}`, `{:outcome
  :rejected :kind .. :reason .. :matching-events [..]}`, `{:outcome
  :deduplicated :sequences [..]}` or `{:outcome :pending-approval
  :proposal-id ..}`."
  [ds context command-type payload definition
   {:keys [client-id correlation-id causation-id idempotency-key authorise key-service payload-limits]
    :or {client-id "skilj-clj"} :as opts}]
  (let [{:keys [ct payload-json] :as prepared}
        (prepare ds context command-type payload definition opts)
        _ (when authorise (authorise prepared))
        submit-decided! (fn [prepared]
                          ;; Sent back to the read once when a blind-index key
                          ;; rotation committed between the read and the lock
                          ;; (docs/architecture.md §209), or a retraction that
                          ;; reaches a snapshot state it read (§235).
                          (try (submit-decided! ds context command-type prepared definition opts)
                               (catch clojure.lang.ExceptionInfo e
                                 (if (#{:blind-tags-rotated :snapshot-retracted-meanwhile} (:skilj/error (ex-data e)))
                                   (submit-decided! ds context command-type
                                                    (prepare ds context command-type payload definition opts)
                                                    definition opts)
                                   (throw e)))))
        ;; A type with an approval policy is proposed, not decided (§221);
        ;; an approval's own submission skips this.
        routed (when-not (:approved opts)
                 (approvals/route! ds context {:ct ct :command-type command-type :client-id client-id
                                               :payload-json payload-json
                                               :correlation-id (ids/present correlation-id)
                                               :causation-id (ids/present causation-id)
                                               :idempotency-key idempotency-key :key-service key-service
                                               :payload-limits payload-limits}))]
    (if (and routed (not= :ordinary (:outcome routed)))
      routed
      (submit-decided! prepared))))

(defn- submit-decided!
  [ds context command-type {:keys [ct decide payload-json payload tags consistency-query query decided-on
                                   snapshot-defs parsed blinder]}
   definition
   {:keys [client-id correlation-id causation-id idempotency-key instance-id sync-projections
           key-service payload-limits deadline blind-index slow-warnings]
    :or {client-id "skilj-clj" instance-id ""}}]
  (let [causation-id (ids/present causation-id)
        schema (db/schema-ident context)
        now (ids/now)
        generation (enc/generation ds context)
        command-fields (enc/sensitive-fields (:sensitive_fields ct))
        ;; The command's own keys, before the lock, as skilj resolves them.
        stored-command (encrypt-row key-service ds context command-fields payload-json)
        ;; Inside the write's transaction, everything goes through its own
        ;; connection: waiting on the pool for a second one could exhaust it.
        ;; The decision, and how long decide itself took, without decrypting
        ;; the history it is handed (docs/architecture.md §203).
        decide-on (fn [connectable matching states]
                    (let [history (history-for-decide connectable context key-service matching)
                          started (System/nanoTime)
                          decision (run-decide decide payload history states command-type context now deadline)]
                      [decision (- (System/nanoTime) started)]))
        read-started (System/nanoTime)
        {:keys [covered states] read-events :events} (read-for-decision ds context query snapshot-defs)
        initial-matching (q/select-matching decided-on read-events)
        read-nanos (- (System/nanoTime) read-started)
        [initial decide-nanos] (decide-on ds initial-matching states)
        _ (log/debugf "skilj: command optimistic read in %s: %s read %d events in %d us, decided in %d us"
                      context command-type (count read-events) (quot read-nanos 1000) (quot decide-nanos 1000))
        _ (slow/note-resolved! slow-warnings context command-type read-nanos (count read-events)
                               decide-nanos (count initial-matching))
        correlation-id (or (ids/present correlation-id) (ids/token-id))
        result
        (jdbc/with-transaction [tx ds]
          (let [locked (:next_value (db/query-one tx [(str "SELECT next_value FROM " schema
                                                           ".sequence FOR UPDATE")]))]
            (if-let [sequences (and idempotency-key
                                    (lookup-idempotency-key tx schema command-type client-id idempotency-key))]
              {:outcome :deduplicated :sequences sequences}
              (let [;; The tags, and the history read with them, were derived
                    ;; before the lock: after a key rotation they are of the
                    ;; old generation and match nothing stored (§209).
                    ;; Compared per command: an earlier one may have
                    ;; refreshed the generations already.
                    _ (when blinder
                        (blind/refresh-generations! tx blind-index context)
                        (when (not= tags (q/derive-tags (mapv q/json->mapping (json/read-str (:tag_mappings ct)))
                                                        parsed blinder context))
                          (throw (blind/rotated-error context))))
                    delta (when (and (> locked covered) (seq query) (not (q/reads-nothing? query)))
                            (events/matching tx context (mapv #(assoc % :latest nil) query)
                                             {:after covered :up-to locked}))
                    history (if (seq delta)
                              (->> (concat read-events delta)
                                   (reduce (fn [m e] (assoc m (:sequence e) e)) (sorted-map))
                                   vals vec)
                              read-events)
                    ;; A snapshot item's new events are folded into its state.
                    ;; A retraction since the read that reaches into a state
                    ;; would need the value's whole history refolded, holding
                    ;; up every writer: the command goes back to its read.
                    states (if (and (seq delta) (seq states))
                             (if (seq (snapshots/stale-states consistency-query states history))
                               (throw (snapshots/retracted-meanwhile-error context))
                               (snapshots/fold-into-states snapshot-defs consistency-query states history))
                             states)
                    boundary (let [b (q/boundary query history) sb (snapshots/states-boundary states)]
                               (if (and b sb) (max b sb) (or b sb)))
                    matching (q/select-matching decided-on history)
                    decision (with-stances tx context ct tags
                               (if (seq delta)
                                 ;; Every other command in the bounded context
                                 ;; waits for this one (§203).
                                 (let [[d nanos] (decide-on tx matching states)]
                                   (log/debugf "skilj: command decide under lock in %s: %s decided on %d events in %d us"
                                               context command-type (count matching) (quot nanos 1000))
                                   (slow/note-decide! slow-warnings context command-type nanos (count matching) true)
                                   d)
                                 initial))]
                (if-let [{:keys [kind reason]} (:rejected decision)]
                  {:outcome :rejected :kind kind :reason reason :matching-events matching}
                  (let [rows (mapv (fn [row]
                                     (merge row (encrypt-row key-service tx context (:sensitive-fields row)
                                                             (:payload-json row))))
                                   (build-events tx context (:accepted decision) blinder))
                        ;; As stored - after encryption - and before anything
                        ;; is written (docs/architecture.md §238).
                        limits (pl/for-context (or payload-limits (pl/base {})) tx context)
                        _ (pl/check! limits context :command command-type (:payload-json stored-command))
                        _ (doseq [row rows] (pl/check! limits context :event (:event-type row) (:payload-json row)))
                        sequences (mapv #(+ locked 1 %) (range (count rows)))
                        ;; Every blob reference is to a blob this bounded
                        ;; context holds, before anything is written (§239).
                        blob-claims (into (blobs/claims (blobs/fields-of (:blob_fields ct)) (:payload-json stored-command))
                                          (mapcat (fn [row sequence] (blobs/claims (:blob-fields row) (:payload-json row) sequence))
                                                  rows sequences))
                        _ (blobs/check-claims! tx context blob-claims)
                        _ (when (or (seq (:key-ids stored-command)) (some (comp seq :key-ids) rows))
                            (enc/lock-generation! tx context generation))
                        external-id (ids/token-id)
                        command-id (:id (db/query-one
                                         tx [(str "INSERT INTO " schema ".commands (external_id,"
                                                  " command_type_name, payload, metadata_type, metadata_version,"
                                                  " metadata_client_id, metadata_created_at, metadata_correlation_id,"
                                                  " metadata_causation_id, consistency_tags, consistency_boundary,"
                                                  " consistency_query) VALUES (?,?,?,?,?,?,?,?,?,?::jsonb,?,?::jsonb)"
                                                  " RETURNING id")
                                             external-id command-type (:payload-json stored-command) command-type
                                             (:schema_version ct) client-id now correlation-id causation-id
                                             (json/write-str (mapv q/tag->json tags))
                                             boundary
                                             (json/write-str (mapv q/item->json consistency-query))]))
                        written (mapv (fn [row sequence]
                                        {:bounded-context context
                                         :sequence sequence
                                         :event-type (:event-type row)
                                         :payload (json/read-keywordized (:payload-json row))
                                         :payload-json (:payload-json row)
                                         :tags (:tags row)
                                         :metadata {:type (:event-type row) :version (:version row)
                                                    :client-id client-id :created-at (.toInstant now)
                                                    :correlation-id correlation-id :causation-id external-id}
                                         :origin {:kind "command_triggered" :command-id command-id}})
                                      rows sequences)]
                    (enc/link-keys! tx context "command_encryption_keys" "command_id" command-id
                                    (:key-ids stored-command))
                    (when (seq written)
                      (db/execute! tx [(str "UPDATE " schema ".sequence SET next_value = ?") (peek sequences)]))
                    (let [sync-names (projections/sync-projection-names tx context)]
                      (doseq [[e row] (map vector written rows)]
                        (events/insert-event! tx context e)
                        (enc/link-keys! tx context "event_encryption_keys" "event_sequence" (:sequence e) (:key-ids row))
                        (projections/fold-into-sync-projections! tx context sync-projections sync-names e)))
                    (blobs/record-claims! tx context blob-claims command-id now)
                    (when idempotency-key
                      (db/execute! tx [(str "INSERT INTO " schema ".idempotency_keys (command_type_name,"
                                            " client_id, idempotency_key, triggered_event_sequences, created_at)"
                                            " VALUES (?, ?, ?, ?::bigint[], ?)")
                                       command-type client-id idempotency-key
                                       (into-array Long sequences) now]))
                    {:outcome :accepted
                     :command {:id external-id
                               :internal-id command-id
                               :command-type command-type
                               :payload payload
                               :tags tags
                               :consistency-boundary boundary
                               :consistency-query consistency-query
                               :metadata {:client-id client-id :created-at (.toInstant now)
                                          :correlation-id correlation-id :causation-id causation-id}}
                     :events written}))))))]
    (when (and (= :accepted (:outcome result)) (seq (:events result)))
      (try (events/notify-appended! ds context (map :sequence (:events result)) instance-id)
           (catch Exception _ nil)))
    result))
