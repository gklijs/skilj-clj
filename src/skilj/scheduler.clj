(ns skilj.scheduler
  "Scheduled event types - skilj's CreateSystemEvent and SkipMissedOccurrences.

  An event type declaring `:schedule` (a cron expression, see `skilj.cron`)
  gets one `system_triggered` event per occurrence, with the payload its
  `:scheduled-payload` function returns. How far a schedule is accounted for
  is the type's `schedule_position`, shared by every instance - Rust or
  Clojure - so an occurrence fires once however many instances run. Each tick
  raises the occurrences that came due since, in ascending order, and its
  `missed_occurrence_policy` says what a backlog (occurrences that passed
  while nothing ran) means:

  - `replay_backlog`: every occurrence fires, in order.
  - `fire_once`: only a backlog's last occurrence fires.
  - `skip`: an occurrence fires only when nothing is missed before it; a gap
    is closed by moving the position to now, firing nothing.

  An occurrence is fired in one transaction that locks the type's row,
  checks the occurrence again against the locked position, writes the event
  with the next sequence, folds the sync projections and moves the position
  and `last_fired_at` to the occurrence."
  (:require [skilj.blobs :as blobs]
            [clojure.tools.logging :as log]
            [next.jdbc :as jdbc]
            [skilj.cron :as cron]
            [skilj.db :as db]
            [skilj.encryption :as enc]
            [skilj.payload-limits :as pl]
            [skilj.events :as events]
            [skilj.ids :as ids]
            [skilj.json :as json]
            [skilj.projections :as projections]
            [skilj.query :as q]
            [skilj.registry :as registry]
            [skilj.schema :as schema])
  (:import (java.time Instant OffsetDateTime ZoneOffset)
           (java.time.temporal ChronoUnit)))

(def max-occurrences-per-tick
  "How many occurrences of one type a tick raises at most, as in skilj."
  1000)

(def ^:private policies
  (into {} (map (fn [[k v]] [v k])) registry/missed-occurrence-policies))

(defn- scheduled-row
  "The event type's row as the scheduler reads it, with its bounded context's
  status, or nil."
  [connectable context event-type lock?]
  (some-> (db/query-one connectable
                        [(str "SELECT t.name, t.schema, t.schema_version, t.tag_mappings::text AS tag_mappings,"
                              " t.sensitive_fields::text AS sensitive_fields,"
                              " t.private_fields::text AS private_fields, t.blob_fields::text AS blob_fields,"
                              " t.system_triggered_allowed, t.system_triggered_schedule,"
                              " t.missed_occurrence_policy, t.schedule_position, t.last_fired_at,"
                              " (SELECT status FROM bounded_contexts WHERE name = ?) AS context_status"
                              " FROM " (db/schema-ident context) ".event_types t WHERE t.name = ?"
                              (when lock? " FOR UPDATE OF t"))
                         context event-type])
          (update :missed_occurrence_policy policies)
          (update :schedule_position #(some-> % db/->instant))
          (update :last_fired_at #(some-> % db/->instant))))

(defn- schedule-of
  "`[schedule policy position]` when the row is scheduled in an active bounded
  context, else nil."
  [{:keys [system_triggered_allowed system_triggered_schedule missed_occurrence_policy
           schedule_position context_status]}]
  (when (and system_triggered_allowed system_triggered_schedule missed_occurrence_policy
             schedule_position (= "active" context_status))
    [system_triggered_schedule missed_occurrence_policy schedule_position]))

(defn- after? [^Instant a ^Instant b] (.isAfter a b))

(defn- nothing-later-is-due? [schedule occurrence-at now]
  (let [next (cron/next-occurrence-after schedule occurrence-at)]
    (or (nil? next) (after? next now))))

(defn eligible?
  "CreateSystemEvent's guards: whether the occurrence at `occurrence-at`
  fires now, given the event type's row."
  [row ^Instant occurrence-at ^Instant now]
  (if-let [[schedule policy position] (schedule-of row)]
    (and (not (after? occurrence-at now))
         (after? occurrence-at position)
         (case policy
           :replay-backlog true
           :fire-once (nothing-later-is-due? schedule occurrence-at now)
           :skip (and (= occurrence-at (cron/next-occurrence-after schedule position))
                      (nothing-later-is-due? schedule occurrence-at now))))
    false))

(defn fire!
  "Fires the occurrence of the declared event type `definition` at
  `occurrence-at` - skilj's `fire_system_event`. Returns the event written,
  or nil when the occurrence turns out not to be eligible once the type's
  row is locked (another instance fired it, say). `opts`: `:now` (an
  Instant), `:sync-projections` (the declared projections by name),
  `:instance-id`."
  [ds context {:keys [name scheduled-payload] :as _definition}
   ^Instant occurrence-at {:keys [now sync-projections instance-id key-service payload-limits] :or {instance-id ""}}]
  (let [^OffsetDateTime stamp (if now
                                 (OffsetDateTime/ofInstant (.truncatedTo now ChronoUnit/MICROS) ZoneOffset/UTC)
                                 (ids/now))
        now (.toInstant stamp)
        ;; Application code, so called before any lock is taken, as skilj does.
        payload (scheduled-payload {:bounded-context context :event-type name
                                    :occurrence-at occurrence-at})
        payload-json (json/write-str payload)
        s (db/schema-ident context)
        ;; The keys before any lock, as skilj resolves them. A scheduled event
        ;; skilj can't encrypt is stored with its sensitive fields null.
        fields (enc/sensitive-fields (:sensitive_fields (scheduled-row ds context name false)))
        generation (when (seq fields) (enc/generation ds context))
        keys (try (enc/resolve-keys! key-service ds context fields (json/read-str payload-json))
                  (catch clojure.lang.ExceptionInfo e
                    (if (= :sensitive-field-without-subject (:skilj/error (ex-data e)))
                      ::redact
                      (throw e))))
        event
        (jdbc/with-transaction [tx ds]
          (let [row (scheduled-row tx context name true)]
            (when (and row (eligible? row occurrence-at now))
              (when-let [errs (seq (schema/errors (:schema row) payload-json))]
                (throw (ex-info (str "scheduled payload of " name " doesn't match its schema: " (first errs))
                                {:skilj/error :invalid-event-payload :event-type name :errors (vec errs)})))
              (when (not= fields (enc/sensitive-fields (:sensitive_fields row)))
                (throw (ex-info (str "event type " name " was registered again meanwhile; trying again next tick")
                                {:skilj/error :registration-changed :event-type name})))
              (let [sequence (inc (:next_value (db/query-one tx [(str "SELECT next_value FROM " s
                                                                      ".sequence FOR UPDATE")])))
                    parsed (json/read-str payload-json)
                    {protected :payload key-ids :key-ids}
                    (if (= ::redact keys)
                      {:payload (enc/redact-all fields parsed) :key-ids []}
                      (try (enc/protect fields parsed keys)
                           (catch clojure.lang.ExceptionInfo x
                             (if (#{:sensitive-field-without-subject :sensitive-field-unresolvable}
                                  (:skilj/error (ex-data x)))
                               {:payload (enc/redact-all fields parsed) :key-ids []}
                               (throw x)))))
                    _ (when (seq key-ids) (enc/lock-generation! tx context generation))
                    stored-json (if (seq fields) (json/write-str protected) payload-json)
                    e {:bounded-context context
                       :sequence sequence
                       :event-type name
                       :payload (json/read-keywordized stored-json)
                       :payload-json stored-json
                       :tags (q/derive-tags (mapv q/json->mapping (json/read-str (:tag_mappings row)))
                                            (json/read-str payload-json))
                       :metadata {:type name :version (:schema_version row) :client-id "system"
                                  :created-at now :correlation-id (ids/token-id) :causation-id nil}
                       :origin {:kind "system_triggered"}}]
                ;; As stored, after encryption (docs/architecture.md §238).
                (pl/check-event! (pl/for-context (or payload-limits (pl/base {})) tx context) context e)
                (let [claims (blobs/claims (blobs/fields-of (:blob_fields row)) stored-json sequence)]
                  (blobs/check-claims! tx context claims)
                  (db/execute! tx [(str "UPDATE " s ".sequence SET next_value = ?") sequence])
                  (events/insert-event! tx context e)
                  (blobs/record-claims! tx context claims nil stamp))
                (enc/link-keys! tx context "event_encryption_keys" "event_sequence" sequence key-ids)
                (projections/fold-into-sync-projections!
                 tx context sync-projections (projections/sync-projection-names tx context) e)
                (let [at (OffsetDateTime/ofInstant occurrence-at ZoneOffset/UTC)]
                  (db/execute! tx [(str "UPDATE " s ".event_types SET schedule_position = ?,"
                                        " last_fired_at = ? WHERE name = ?") at at name]))
                e))))]
    (when event
      (try (events/notify-appended! ds context [(:sequence event)] instance-id)
           (catch Exception _ nil)))
    event))

(defn skip-missed!
  "Closes a `skip` type's gap - skilj's SkipMissedOccurrences: moves its
  schedule position to `now`, firing nothing. Returns the new position, or
  nil when that is a no-op once the row is locked."
  [ds context event-type ^Instant now]
  (jdbc/with-transaction [tx ds]
    (let [row (scheduled-row tx context event-type true)]
      (when (and (:system_triggered_allowed row)
                 (= :skip (:missed_occurrence_policy row))
                 (= "active" (:context_status row))
                 (:schedule_position row)
                 (after? now (:schedule_position row)))
        (db/execute! tx [(str "UPDATE " (db/schema-ident context) ".event_types SET schedule_position = ?"
                              " WHERE name = ?")
                         (OffsetDateTime/ofInstant now ZoneOffset/UTC) event-type])
        now))))

(defn tick-event-type!
  "Raises what came due for one declared scheduled event type, as skilj's
  scheduler tick does. Returns the events written."
  [ds context definition ^Instant now opts]
  (let [now (.truncatedTo now ChronoUnit/MICROS)
        opts (assoc opts :now now)
        fire (fn [at] (fire! ds context definition at opts))]
    (if-let [[schedule policy position] (some-> (scheduled-row ds context (:name definition) false)
                                                schedule-of)]
      (if (= :fire-once policy)
        ;; Only a backlog's last occurrence can fire, so it is raised directly.
        (let [last-due (cron/latest-occurrence-at-or-before schedule now)]
          (if (and last-due (after? last-due position))
            (filterv some? [(fire last-due)])
            []))
        (loop [cursor position n 0 written []]
          (let [at (when (< n max-occurrences-per-tick) (cron/next-occurrence-after schedule cursor))]
            (cond
              (or (nil? at) (after? at now)) written
              (and (= :skip policy) (not (nothing-later-is-due? schedule at now)))
              (do (skip-missed! ds context (:name definition) now) written)
              :else (let [e (fire at)]
                      (recur at (inc n) (cond-> written e (conj e))))))))
      [])))

(defn tick!
  "One scheduler pass over every declared scheduled event type of
  `contexts` (`{name definition}`); returns the events written. A failure
  is thrown with `:throw? true`, and otherwise logged and retried the next
  pass. Either way a failing occurrence holds back the ones after it."
  [ds contexts ^Instant now {:keys [instance-id throw? key-service payload-limits]}]
  (vec
   (for [[context {:keys [event-types projections]}] contexts
         definition event-types
         :when (:schedule definition)
         e (try
             (tick-event-type! ds context definition now
                               {:instance-id instance-id
                                :key-service key-service
                                :payload-limits payload-limits
                                :sync-projections (into {} (map (juxt :name identity))
                                                        (filter :sync projections))})
             (catch Exception e
               (when throw? (throw e))
               (log/warnf e "skilj: firing scheduled event type %s/%s failed" context (:name definition))
               []))]
     e)))
