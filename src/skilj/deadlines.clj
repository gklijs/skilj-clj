(ns skilj.deadlines
  "Per-entity deadlines (docs/architecture.md §46, §115, §212, §213), as
  skilj's `ScheduleDeadline`, `CancelDeadline`, `FireDueDeadline` and
  `RetryDeadline` keep them, on the same tables:

  - A schedule reacts to each committed event of one type in its bounded
    context (read from a cursor in `deadline_cursors`): its `:schedule`
    function, given the event's payload, answers nil or a deadline -
    `{:fire-at Instant :command-type .. :payload {..} :tags [{:key :value}]
    :expires-at Instant :recurrence {:schedule cron :policy :skip|:fire-once|
    :fire-all :start-at :end-at :valid-until}}` - stored as a pending row of
    `deadlines` with the id `<schedule>:<sequence>`.
  - A cancel reacts to an event of another type and cancels the schedule's
    pending rows carrying any of the tags its `:cancel-tags` answers.
  - Due rows fire: their command is submitted under the client id
    \"deadline\" and the idempotency key `skilj-deadline:<id>`, decide
    getting `:deadline {:scheduled-at :deadline-at :expired}`; a recurring
    one inserts its next occurrence (`<id>#r<n>`) first. A failure is
    retried with backoff and, past the retry policy, parked. A row whose
    command type this engine doesn't declare waits for an instance that
    does.

  A bounded context declares them:

      {:deadlines [{:name \"PaymentDue\" :on \"OrderPlaced\" :command-type \"RemindPayment\"
                    :schedule (fn [payload] {:fire-at .. :payload {..} :tags [..]})}]
       :deadline-cancels [{:name \"PaymentMade\" :on \"OrderPaid\" :deadline \"PaymentDue\"
                           :cancel-tags (fn [payload] [{:key \"order\" :value (:order_id payload)}])}]}

  `:start-from` (`:beginning`, the default, `:latest`, a sequence or an
  Instant) seeds a cursor that doesn't exist yet; `:target-context` names
  the command's bounded context when it isn't the schedule's."
  (:require [clojure.string :as str]
            [clojure.tools.logging :as log]
            [skilj.cron :as cron]
            [skilj.db :as db]
            [skilj.events :as events]
            [skilj.ids :as ids]
            [skilj.json :as json])
  (:import (java.time Duration Instant OffsetDateTime ZoneOffset)))

(def ^:private max-per-tick 1000)

(defn- odt ^OffsetDateTime [^Instant i] (when i (OffsetDateTime/ofInstant i ZoneOffset/UTC)))

(defn- cursor [ds context owner]
  (:last_dispatched_sequence (db/query-one ds [(str "SELECT last_dispatched_sequence FROM " (db/schema-ident context)
                                                    ".deadline_cursors WHERE cursor_owner = ?") owner])))

(defn- set-cursor! [ds context owner sequence]
  (db/execute! ds [(str "INSERT INTO " (db/schema-ident context) ".deadline_cursors (cursor_owner,"
                        " last_dispatched_sequence, updated_at) VALUES (?, ?, ?) ON CONFLICT (cursor_owner) DO UPDATE SET"
                        " last_dispatched_sequence = EXCLUDED.last_dispatched_sequence, updated_at = EXCLUDED.updated_at")
                   owner sequence (ids/now)]))

(defn- highest-of-type [ds context type-name ^Instant at-or-before]
  (or (:m (db/query-one ds [(str "SELECT MAX(sequence) AS m FROM " (db/schema-ident context) ".events"
                                 " WHERE event_type_name = ? AND (?::timestamptz IS NULL OR metadata_created_at <= ?)")
                            type-name (odt at-or-before) (odt at-or-before)]))
      -1))

(defn- seed!
  "A cursor seen for the first time, seeded as `:start-from` says. True
  when it was seeded (and nothing is dispatched this tick)."
  [ds context owner source-type start-from]
  (when (and (nil? (cursor ds context owner)) (not (contains? #{nil :beginning} start-from)))
    (set-cursor! ds context owner
                 (cond (= :latest start-from) (highest-of-type ds context source-type nil)
                       (integer? start-from) start-from
                       (instance? Instant start-from) (highest-of-type ds context source-type start-from)))
    true))

(def ^:private policies {:skip "skip" :fire-once "fire_once" :fire-all "fire_all"})

(defn- tags-json [tags] (json/write-str (mapv (fn [{:keys [key value]}] {"key" key "value" value}) tags)))

(defn catch-up-schedule!
  "skilj's `catch_up_schedule_deadline` for the schedule declared in
  `context`."
  [ds context {:keys [name on schedule start-from command-type target-context]}]
  (when-not (seed! ds context name on start-from)
    (let [s (db/schema-ident context)
          after (or (cursor ds context name) -1)]
      (doseq [e (events/read-events ds context {:after after :limit max-per-tick :types [on]})]
        (when-let [spec (try (schedule (:payload e))
                             (catch Exception ex
                               (log/warnf ex "skilj: deadline schedule %s failed on event %d - skipping" name (:sequence e))
                               nil))]
          (let [{:keys [fire-at expires-at tags payload recurrence]} spec
                {rs :schedule rp :policy :keys [start-at end-at valid-until]} recurrence
                ^Instant fire-at fire-at]
            (if (and recurrence (or (and start-at (.isBefore fire-at start-at))
                                    (and end-at (.isAfter fire-at end-at))
                                    (and valid-until (.isAfter fire-at valid-until))))
              (log/warnf "skilj: deadline schedule %s: the first occurrence of event %d is outside its own recurrence window - skipping"
                         name (:sequence e))
              (let [id (str name ":" (:sequence e))]
                (db/execute! ds [(str "INSERT INTO " s ".deadlines (id, schedule_name, fire_at, expires_at, tags, correlation_id,"
                                      " target_bounded_context, target_command_type, payload, status, created_at,"
                                      " recurrence_schedule, recurrence_policy, recurrence_start_at, recurrence_end_at,"
                                      " recurrence_valid_until, recurrence_parent_id, recurrence_sequence)"
                                      " VALUES (?,?,?,?,?::jsonb,?,?,?,?,'pending',?,?,?,?,?,?,?,?) ON CONFLICT (id) DO NOTHING")
                                 id name (odt fire-at) (odt expires-at) (tags-json tags)
                                 (get-in e [:metadata :correlation-id]) (or target-context context) command-type
                                 (json/write-str payload) (ids/now) rs (some-> rp policies)
                                 (odt start-at) (odt end-at) (odt valid-until)
                                 (when recurrence id) (when recurrence 0)])))))
        (set-cursor! ds context name (:sequence e))))))

(defn- schedule-backlog-start
  "Where the schedule a cancel serves still has to dispatch: `[:sequence n]`
  in the same bounded context, `[:time t]` across contexts, nil when it has
  caught up."
  [ds cancel-context {:keys [schedule-context schedule]}]
  (let [after (or (cursor ds schedule-context (:name schedule)) -1)
        first-row (db/query-one ds [(str "SELECT sequence, metadata_created_at FROM " (db/schema-ident schedule-context)
                                         ".events WHERE event_type_name = ? AND sequence > ? ORDER BY sequence LIMIT 1")
                                    (:on schedule) after])]
    (when first-row
      (if (= cancel-context schedule-context)
        [:sequence (:sequence first-row)]
        [:time (db/->instant (:metadata_created_at first-row))]))))

(defn catch-up-cancel!
  "skilj's `catch_up_cancel_deadline` for the cancel declared in `context`;
  `target` is `{:schedule <the schedule's declaration> :schedule-context ..}`.
  A cancel never runs ahead of its schedule: an event the schedule hasn't
  dispatched yet waits."
  [ds context {:keys [name on cancel-tags start-from]} {:keys [schedule schedule-context] :as target}]
  (when-not (seed! ds context name on start-from)
    (let [after (or (cursor ds context name) -1)
          before (schedule-backlog-start ds context target)]
      (loop [[e & more] (events/read-events ds context {:after after :limit max-per-tick :types [on]})]
        (when e
          (when (case (first before)
                  nil true
                  :sequence (< (:sequence e) (second before))
                  :time (.isBefore ^Instant (get-in e [:metadata :created-at]) (second before)))
            (let [tags (try (cancel-tags (:payload e))
                            (catch Exception ex
                              (log/warnf ex "skilj: deadline cancel %s failed on event %d - skipping" name (:sequence e))
                              nil))]
              (when (seq tags)
                (db/execute! ds (into [(str "UPDATE " (db/schema-ident schedule-context) ".deadlines SET status = 'cancelled',"
                                            " resolved_at = ?, payload = '{}' WHERE schedule_name = ? AND status = 'pending' AND ("
                                            (str/join " OR " (repeat (count tags) "tags @> ?::jsonb")) ")")
                                       (ids/now) (:name schedule)]
                                      (map #(tags-json [%]) tags)))))
            (set-cursor! ds context name (:sequence e))
            (recur more)))))))

;; --- firing ---------------------------------------------------------------------------

(def default-retry
  "skilj-retry's default policy: 1 s, doubling, at most 5 minutes apart,
  parked after 5 attempts."
  {:initial-ms 1000 :multiplier 2.0 :max-ms 300000 :max-attempts 5 :max-elapsed-ms nil})

(defn- backoff-ms [{:keys [initial-ms multiplier max-ms]} attempt]
  (long (min max-ms (* initial-ms (Math/pow multiplier (dec attempt))))))

(defn- exhausted? [{:keys [max-attempts max-elapsed-ms]} attempt elapsed-ms]
  (or (and max-attempts (>= attempt max-attempts)) (and max-elapsed-ms (>= elapsed-ms max-elapsed-ms))))

(defn next-fire-at
  "skilj's `next_recurrence_fire_at`: the next occurrence of a recurring
  deadline that fired at `previous`, by its missed run policy, or nil when
  the chain ends."
  [{:keys [schedule policy start-at end-at valid-until]} ^Instant previous ^Instant now]
  (when-not (and valid-until (.isAfter now valid-until))
    (when-let [^Instant candidate
               (case policy
                 :skip (cron/next-occurrence-after schedule (if (.isAfter now previous) now previous))
                 :fire-once (let [latest (cron/latest-occurrence-at-or-before schedule now)]
                              (if (and latest (.isAfter ^Instant latest previous))
                                latest
                                (cron/next-occurrence-after schedule previous)))
                 :fire-all (cron/next-occurrence-after schedule previous))]
      (when-not (or (and start-at (.isBefore candidate start-at))
                    (and end-at (.isAfter candidate end-at))
                    (and valid-until (.isAfter candidate valid-until)))
        candidate))))

(def ^:private policy-keys {"skip" :skip "fire_once" :fire-once "fire_all" :fire-all})

(defn- recurrence-of [row]
  (when-let [p (and (:recurrence_schedule row) (policy-keys (:recurrence_policy row)))]
    {:schedule (:recurrence_schedule row) :policy p
     :start-at (some-> (:recurrence_start_at row) db/->instant)
     :end-at (some-> (:recurrence_end_at row) db/->instant)
     :valid-until (some-> (:recurrence_valid_until row) db/->instant)}))

(defn- mark-fired! [ds s id now]
  (db/execute! ds [(str "UPDATE " s ".deadlines SET status = 'fired', resolved_at = ?, payload = '{}'"
                        " WHERE id = ? AND status IN ('pending', 'firing')") now id]))

(defn- advance-chain!
  "A recurring deadline's next occurrence, inserted before the fired mark
  under a deterministic id."
  [ds s row now]
  (when-let [r (recurrence-of row)]
    (if-let [next-at (next-fire-at r (db/->instant (:fire_at row)) (.toInstant ^OffsetDateTime now))]
      (let [parent (or (:recurrence_parent_id row) (:id row))
            n (inc (or (:recurrence_sequence row) 0))]
        (db/execute! ds [(str "INSERT INTO " s ".deadlines (id, schedule_name, fire_at, expires_at, tags, correlation_id,"
                              " target_bounded_context, target_command_type, payload, status, created_at,"
                              " recurrence_schedule, recurrence_policy, recurrence_start_at, recurrence_end_at,"
                              " recurrence_valid_until, recurrence_parent_id, recurrence_sequence)"
                              " VALUES (?,?,?,?,?::jsonb,?,?,?,?,'pending',?,?,?,?,?,?,?,?) ON CONFLICT (id) DO NOTHING")
                         (str parent "#r" n) (:schedule_name row) (odt next-at) (:expires_at row) (:tags row)
                         (:correlation_id row) (:target_bounded_context row) (:target_command_type row) (:payload row)
                         now (:recurrence_schedule row) (:recurrence_policy row) (:recurrence_start_at row)
                         (:recurrence_end_at row) (:recurrence_valid_until row) parent n]))
      (when-not (or (cron/valid? (:recurrence_schedule row)))
        (log/warnf "skilj: deadline %s's recurrence schedule does not parse - ending the chain" (:id row))))))

(defn- subject-forgotten?
  "Whether a subject the row's payload names (through its target type's
  sensitive or subject-encrypted blob fields) was forgotten since the row
  was created."
  [ds row]
  (let [ct (db/query-one ds [(str "SELECT sensitive_fields::text AS s, blob_fields::text AS b FROM "
                                  (db/schema-ident (:target_bounded_context row))
                                  ".command_types WHERE name = ?") (:target_command_type row)])
        fields (mapv (fn [{:strs [field subject_key subject_field]}] {:field field :subject-key subject_key :subject-field subject_field})
                     (or (some-> ct :s json/read-str) []))
        blob-fields ((requiring-resolve 'skilj.blobs/fields-of) (:b ct))
        payload (try (json/read-str (:payload row)) (catch Exception _ nil))]
    (boolean
     (and (or (seq fields) (some :subject-key blob-fields)) (map? payload)
          (some (fn [[k v]]
                  (db/query-one ds [(str "SELECT 1 FROM " (db/schema-ident (:target_bounded_context row)) ".encryption_keys"
                                         " WHERE subject_key = ? AND subject_value = ? AND status = 'destroyed'"
                                         " AND destroyed_at >= ?") k v (:created_at row)]))
                (distinct (concat ((requiring-resolve 'skilj.encryption/subjects) fields payload)
                                  ((requiring-resolve 'skilj.blobs/subjects) blob-fields payload))))))))

(defn- resolve-if-forgotten! [ds s row now]
  (when (try (subject-forgotten? ds row) (catch Exception _ false))
    (log/infof "skilj: deadline %s: a subject its payload names was forgotten - resolving it as forgotten" (:id row))
    (db/execute! ds [(str "UPDATE " s ".deadlines SET status = 'forgotten', payload = '{}', resolved_at = ?, firing_at = NULL"
                          " WHERE id = ? AND status = 'firing'") now (:id row)])
    true))

(defn- defer! [ds s row now]
  (db/execute! ds [(str "UPDATE " s ".deadlines SET status = 'pending', firing_at = NULL, next_attempt_at = ?"
                        " WHERE id = ? AND status = 'firing'") (.plusSeconds ^OffsetDateTime now 10) (:id row)]))

(defn- record-failure! [ds s row ^Exception e retry now]
  (when-not (resolve-if-forgotten! ds s row now)
    (let [attempt (inc (:attempt_count row))
          ^Instant first-failed (or (some-> (:first_failed_at row) db/->instant) (.toInstant ^OffsetDateTime now))
          elapsed (.toMillis (Duration/between first-failed (.toInstant ^OffsetDateTime now)))
          message (or (.getMessage e) (str e))]
      (if (exhausted? retry attempt elapsed)
        (let [target (db/schema-ident (:target_bounded_context row))
              request (or (try (json/read-str (:payload row)) (catch Exception _ nil)) (:payload row))]
          (log/errorf "skilj: deadline %s: its command failed %d times - parking it: %s" (:id row) attempt message)
          ((requiring-resolve 'skilj.blobs/park-holding!)
           ds (:target_bounded_context row)
           ((requiring-resolve 'skilj.blobs/type-fields) ds (:target_bounded_context row) "command_types" (:target_command_type row))
           request now
           (fn [tx]
          (:id (db/query-one tx [(str "INSERT INTO " target ".parked_deliveries (id, source, kind, identifier, access_token_id,"
                                " target_bounded_context, target_command_type, request_json, error, attempt_count,"
                                " first_failed_at, last_failed_at, tags) SELECT ?, ?, 'deadline', ?, NULL, ?, ?, ?::jsonb, ?, ?, ?, ?,"
                                " COALESCE((SELECT " target ".extract_plain_tags(ct.tag_mappings, ?::jsonb::text) FROM "
                                target ".command_types ct WHERE ct.name = ?), '[]'::jsonb)"
                                " ON CONFLICT (source, kind, identifier, (COALESCE(access_token_id, ''))) DO UPDATE SET"
                                " target_bounded_context = EXCLUDED.target_bounded_context,"
                                " target_command_type = EXCLUDED.target_command_type, request_json = EXCLUDED.request_json,"
                                " error = EXCLUDED.error, attempt_count = EXCLUDED.attempt_count,"
                                " last_failed_at = EXCLUDED.last_failed_at, tags = EXCLUDED.tags RETURNING id")
                           (ids/token-id) (str "deadline:" (:schedule_name row)) (:id row) (:target_bounded_context row)
                           (:target_command_type row) (json/write-str request) message attempt (odt first-failed) now
                           (json/write-str request) (:target_command_type row)]))))
          (db/execute! ds [(str "UPDATE " s ".deadlines SET status = 'parked', resolved_at = ?, attempt_count = ?,"
                                " last_error = ?, payload = '{}' WHERE id = ? AND status = 'firing'")
                           now attempt message (:id row)])
          (advance-chain! ds s row now))
        (do (log/warnf "skilj: deadline %s: its command failed (attempt %d) - will retry: %s" (:id row) attempt message)
            (db/execute! ds [(str "UPDATE " s ".deadlines SET status = 'pending', firing_at = NULL, attempt_count = ?,"
                                  " first_failed_at = ?, next_attempt_at = ?, last_error = ? WHERE id = ? AND status = 'firing'")
                             attempt (odt first-failed) (.plusNanos ^OffsetDateTime now (* 1000000 (backoff-ms retry attempt)))
                             message (:id row)]))))))

(defn fire-due!
  "skilj's `fire_due_deadlines` for the deadlines `context` holds. `submit`
  is `(fn [row deadline-context] outcome)`, submitting the row's command,
  or nil when this engine doesn't declare its command type (another
  instance fires it). `cancels` are this engine's cancels of schedules in
  `context`, `[{:name :on :schedule-name :context}]`: a row a lagging cancel
  might still cancel waits."
  [ds context submit cancels {:keys [retry now] :or {retry default-retry}}]
  (let [s (db/schema-ident context)
        now (or now (ids/now))
        stale (.minusMinutes ^OffsetDateTime now 5)
        backlog (memoize (fn [{:keys [name on] cancel-context :context}]
                           (when (db/query-one ds ["SELECT 1 FROM bounded_contexts WHERE name = ?" cancel-context])
                             (some-> (db/query-one ds [(str "SELECT metadata_created_at FROM " (db/schema-ident cancel-context)
                                                            ".events WHERE event_type_name = ? AND sequence > ? ORDER BY sequence LIMIT 1")
                                                       on (or (cursor ds cancel-context name) -1)])
                                     :metadata_created_at db/->instant))))]
    (doseq [row (db/query ds [(str "SELECT * FROM " s ".deadlines WHERE (status = 'pending' OR (status = 'firing' AND firing_at <= ?))"
                                   " AND fire_at <= ? AND (next_attempt_at IS NULL OR next_attempt_at <= ?)"
                                   " ORDER BY fire_at LIMIT 1000")
                              stale now now])
            :let [fire-at (db/->instant (:fire_at row))]
            :when (not-any? #(when-let [^Instant b (backlog %)] (not (.isAfter b fire-at)))
                            (filter #(= (:schedule_name row) (:schedule-name %)) cancels))]
      (let [r (recurrence-of row)
            target-context (:target_bounded_context row)
            ct (db/query-one ds [(str "SELECT c.status FROM bounded_contexts c JOIN " (db/schema-ident target-context)
                                      ".command_types ct ON ct.name = ? WHERE c.name = ?")
                                 (:target_command_type row) target-context])]
        (cond
          (and r (:valid-until r) (.isAfter (.toInstant ^OffsetDateTime now) (:valid-until r)))
          (mark-fired! ds s (:id row) now)

          (nil? ct)
          (do (log/warnf "skilj: deadline %s's target command type %s/%s isn't registered - marking it fired without submitting"
                         (:id row) target-context (:target_command_type row))
              (mark-fired! ds s (:id row) now))

          (not= "active" (:status ct))
          (do (log/warnf "skilj: deadline %s's target bounded context %s is archived - marking it fired without submitting"
                         (:id row) target-context)
              (mark-fired! ds s (:id row) now))

          :else
          (when (db/query-one ds [(str "UPDATE " s ".deadlines SET status = 'firing', firing_at = ? WHERE id = ?"
                                       " AND (status = 'pending' OR (status = 'firing' AND firing_at <= ?))"
                                       " AND (next_attempt_at IS NULL OR next_attempt_at <= ?) RETURNING id")
                                  now (:id row) stale now])
            (when-not (resolve-if-forgotten! ds s row now)
              (let [expires (some-> (:expires_at row) db/->instant)
                    deadline {:scheduled-at fire-at :deadline-at expires
                              :expired (boolean (and expires (.isAfter (.toInstant ^OffsetDateTime now) expires)))}
                    result (try {:outcome (submit row deadline)}
                                (catch Exception e {:error e}))]
                (cond
                  (:error result) (record-failure! ds s row (:error result) retry now)
                  (nil? (:outcome result)) (defer! ds s row now)
                  :else (do (when (= :deduplicated (:outcome (:outcome result)))
                              (log/warnf "skilj: deadline %s's idempotency key was already present - expected after a crash between firing and marking it" (:id row)))
                            (advance-chain! ds s row now)
                            (mark-fired! ds s (:id row) now)))))))))))
