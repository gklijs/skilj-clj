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
  (:require [next.jdbc :as jdbc]
            [skilj.db :as db]
            [skilj.events :as events]
            [skilj.ids :as ids]
            [skilj.json :as json]
            [skilj.projections :as projections]
            [skilj.query :as q]
            [skilj.registry :as registry]
            [skilj.schema :as schema]))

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
  "The optimistic read: the events the query selects, and the position the
  read is complete through - one consistent snapshot."
  [ds context query]
  (if (or (empty? query) (q/reads-nothing? query))
    {:events [] :covered (events/latest-sequence ds context)}
    (jdbc/with-transaction [tx ds {:isolation :repeatable-read :read-only true}]
      (let [covered (events/latest-sequence tx context)]
        {:covered covered
         :events (events/matching tx context query {:up-to covered})}))))

(defn- run-decide
  "Calls decide with the payload, the matching events and the decision
  context: `:now` - the instant the submission is stamped with, the same one
  the command's `created_at` and idempotency row carry - `:bounded-context`
  and `:command-type`."
  [decide payload matching command-type context now]
  (check-decision (decide payload matching {:now (.toInstant ^java.time.OffsetDateTime now)
                                            :bounded-context context
                                            :command-type command-type})
                  command-type))

(defn- build-events
  "The decided events as rows to insert: type checked, payload validated,
  tags derived from the stored type's mappings."
  [tx context specs]
  (let [types (registry/event-types tx context (distinct (map :event-type specs)))]
    (mapv (fn [{:keys [event-type payload]}]
            (let [et (or (get types event-type)
                         (fail :unregistered-event-type
                               (str "event type " event-type " isn't registered in " context)
                               {:event-type event-type}))
                  _ (when-let [p (seq (registry/protections et))]
                      (fail :protected-type (str "event type " event-type " declares " (vec p)
                                                 ", which skilj-clj can't write")
                            {:event-type event-type :protections (vec p)}))
                  payload-json (json/write-str payload)
                  parsed (json/read-str payload-json)]
              (validate! :invalid-event-payload (str "payload of " event-type) (:schema et) payload-json)
              {:event-type event-type
               :version (:schema_version et)
               :payload-json payload-json
               :payload (json/read-keywordized payload-json)
               :tags (q/derive-tags (mapv q/json->mapping (json/read-str (:tag_mappings et))) parsed)}))
          specs)))

;; --- submit -------------------------------------------------------------------

(defn prepare
  "What a submission of `payload` checks and derives before it reads
  anything - shared by submitting, triggering and dry runs: the bounded
  context is active, the type registered and writable, the ids valid and the
  payload on its schema. Returns the stored type (`:ct`), the `:decide`
  function, the payload (`:payload`, `:payload-json`), its consistency
  `:tags`, its `:consistency-query` and the effective `:query`."
  [ds context command-type payload definition {:keys [correlation-id causation-id]}]
  (check-writable! ds context)
  (ids/check-correlation-ids! correlation-id causation-id)
  (let [ct (or (registry/command-type ds context command-type)
               (fail :unregistered-command-type
                     (str "command type " command-type " isn't registered in " context)
                     {:command-type command-type}))
        _ (when-let [p (seq (registry/protections ct))]
            (fail :protected-type (str "command type " command-type " declares " (vec p)
                                       ", which skilj-clj can't write")
                  {:command-type command-type :protections (vec p)}))
        decide (or (:decide definition)
                   (fail :no-decider (str "no decide function for " command-type) {:command-type command-type}))
        payload-json (json/write-str payload)
        _ (validate! :invalid-payload (str "payload of " command-type) (:schema ct) payload-json)
        parsed (json/read-str payload-json)
        tags (q/derive-tags (mapv q/json->mapping (json/read-str (:tag_mappings ct))) parsed)
        consistency-query (if-let [mappings (:consistency-query definition)]
                            (q/derive-query mappings parsed)
                            [])]
    {:ct ct
     :decide decide
     :payload-json payload-json
     :payload (json/read-keywordized payload-json)
     :tags tags
     :consistency-query consistency-query
     :query (q/effective-query consistency-query tags)}))

(defn dry-run
  "What decide would say about the command right now - skilj's DryRunCommand,
  in-process. Nothing is written, no sequence taken and no idempotency key
  looked up. Returns `{:accepted true :events [..]}` with the events it would
  append (type checked, payload validated, tags derived, but no sequence), or
  `{:accepted false :kind .. :reason ..}`; either way with the last 1000
  `:matching-events` decide saw. `opts` as `submit!` takes them; only
  `:authorise` and the ids are read."
  [ds context command-type payload definition {:keys [authorise] :as opts}]
  (let [{:keys [decide payload query] :as prepared} (prepare ds context command-type payload definition opts)
        _ (when authorise (authorise prepared))
        now (ids/now)
        {read-events :events} (read-for-decision ds context query)
        matching (q/select-matching query read-events)
        decision (run-decide decide payload matching command-type context now)
        shown (vec (take-last 1000 matching))]
    (if-let [{:keys [kind reason]} (:rejected decision)]
      {:accepted false :kind kind :reason reason :matching-events shown}
      {:accepted true
       :events (mapv #(-> %
                          (select-keys [:event-type :payload :payload-json :tags])
                          (assoc :bounded-context context))
                     (build-events ds context (:accepted decision)))
       :matching-events shown})))

(defn submit!
  "Submits a command. `definition` is the command type's code side:
  `{:decide (fn [payload matching-events ctx] decision) :consistency-query
  [item-mappings]}`. `opts`: `:client-id` (who submits it), `:correlation-id`,
  `:causation-id`, `:idempotency-key`, `:instance-id`, `:sync-projections`
  (the declared projections by name), and `:authorise`, called with what
  `prepare` returns before anything is read, to refuse the submission by
  throwing.

  Returns `{:outcome :accepted :command {..} :events [..]}`, `{:outcome
  :rejected :kind .. :reason .. :matching-events [..]}` or `{:outcome
  :deduplicated :sequences [..]}`."
  [ds context command-type payload definition
   {:keys [client-id correlation-id causation-id idempotency-key instance-id sync-projections authorise]
    :or {client-id "skilj-clj" instance-id ""} :as opts}]
  (let [{:keys [ct decide payload-json payload tags consistency-query query] :as prepared}
        (prepare ds context command-type payload definition opts)
        _ (when authorise (authorise prepared))
        causation-id (ids/present causation-id)
        schema (db/schema-ident context)
        now (ids/now)
        {:keys [covered] read-events :events} (read-for-decision ds context query)
        initial (run-decide decide payload (q/select-matching query read-events) command-type context now)
        correlation-id (or (ids/present correlation-id) (ids/token-id))
        result
        (jdbc/with-transaction [tx ds]
          (let [locked (:next_value (db/query-one tx [(str "SELECT next_value FROM " schema
                                                           ".sequence FOR UPDATE")]))]
            (if-let [sequences (and idempotency-key
                                    (lookup-idempotency-key tx schema command-type client-id idempotency-key))]
              {:outcome :deduplicated :sequences sequences}
              (let [delta (when (and (> locked covered) (seq query) (not (q/reads-nothing? query)))
                            (events/matching tx context (mapv #(assoc % :latest nil) query)
                                             {:after covered :up-to locked}))
                    history (if (seq delta)
                              (->> (concat read-events delta)
                                   (reduce (fn [m e] (assoc m (:sequence e) e)) (sorted-map))
                                   vals vec)
                              read-events)
                    matching (q/select-matching query history)
                    decision (if (seq delta)
                               (run-decide decide payload matching command-type context now)
                               initial)]
                (if-let [{:keys [kind reason]} (:rejected decision)]
                  {:outcome :rejected :kind kind :reason reason :matching-events matching}
                  (let [rows (build-events tx context (:accepted decision))
                        external-id (ids/token-id)
                        sequences (mapv #(+ locked 1 %) (range (count rows)))
                        command-id (:id (db/query-one
                                         tx [(str "INSERT INTO " schema ".commands (external_id,"
                                                  " command_type_name, payload, metadata_type, metadata_version,"
                                                  " metadata_client_id, metadata_created_at, metadata_correlation_id,"
                                                  " metadata_causation_id, consistency_tags, consistency_boundary,"
                                                  " consistency_query) VALUES (?,?,?,?,?,?,?,?,?,?::jsonb,?,?::jsonb)"
                                                  " RETURNING id")
                                             external-id command-type payload-json command-type
                                             (:schema_version ct) client-id now correlation-id causation-id
                                             (json/write-str (mapv q/tag->json tags))
                                             (q/boundary query history)
                                             (json/write-str (mapv q/item->json consistency-query))]))
                        written (mapv (fn [row sequence]
                                        {:bounded-context context
                                         :sequence sequence
                                         :event-type (:event-type row)
                                         :payload (:payload row)
                                         :payload-json (:payload-json row)
                                         :tags (:tags row)
                                         :metadata {:type (:event-type row) :version (:version row)
                                                    :client-id client-id :created-at (.toInstant now)
                                                    :correlation-id correlation-id :causation-id external-id}
                                         :origin {:kind "command_triggered" :command-id command-id}})
                                      rows sequences)]
                    (when (seq written)
                      (db/execute! tx [(str "UPDATE " schema ".sequence SET next_value = ?") (peek sequences)]))
                    (let [sync-names (projections/sync-projection-names tx context)]
                      (doseq [e written]
                        (events/insert-event! tx context e)
                        (projections/fold-into-sync-projections! tx context sync-projections sync-names e)))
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
                               :consistency-boundary (q/boundary query history)
                               :consistency-query consistency-query
                               :metadata {:client-id client-id :created-at (.toInstant now)
                                          :correlation-id correlation-id :causation-id causation-id}}
                     :events written}))))))]
    (when (and (= :accepted (:outcome result)) (seq (:events result)))
      (try (events/notify-appended! ds context (map :sequence (:events result)) instance-id)
           (catch Exception _ nil)))
    result))
