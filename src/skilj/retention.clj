(ns skilj.retention
  "skilj's retention tasks: recorded idempotency keys and external message
  keys are deleted after `config.idempotency_key_retention` (48 hours by
  default), and resolved deadlines after the deadline retention (30 days).
  Like skilj's, each sweep covers every bounded context on the database, not
  only the declared ones, and deletes at most `batch-size` rows per statement,
  repeating until a statement comes back short."
  (:require [clojure.tools.logging :as log]
            [skilj.db :as db])
  (:import (java.time Duration Instant OffsetDateTime ZoneOffset)))

(def default-idempotency-key-retention
  "skilj's `DEFAULT_IDEMPOTENCY_KEY_RETENTION`: 48 hours."
  (Duration/ofHours 48))

(def default-deadline-retention
  "skilj's `DEFAULT_DEADLINE_RETENTION`: 30 days."
  (Duration/ofDays 30))

(def batch-size
  "Rows one delete removes at most (skilj's `IDEMPOTENCY_KEY_CLEANUP_BATCH`)."
  10000)

(defn- cutoff ^OffsetDateTime [^Instant now ^Duration retention]
  (OffsetDateTime/ofInstant
   (try (.minus now retention) (catch java.time.DateTimeException _ Instant/MIN))
   ZoneOffset/UTC))

(defn- delete-older!
  "Deletes up to `batch-size` rows of `table` in `context` whose `column` is
  before `cutoff` and that meet `condition` (fixed SQL, never caller input)."
  [ds context ^String table ^String condition ^String column ^OffsetDateTime cutoff]
  (let [t (str (db/schema-ident context) "." table)]
    (:next.jdbc/update-count
     (first (db/execute! ds [(str "DELETE FROM " t " WHERE ctid IN (SELECT ctid FROM " t
                                  " WHERE " condition " AND " column " < ? LIMIT ?)")
                             cutoff batch-size])))))

(def ^:private targets
  {:idempotency-keys
   ;; External events' message keys share the retention (skilj's §175); the
   ;; counts are summed, so a batch is full while either table filled its own.
   (fn [ds context cutoff]
     (+ (delete-older! ds context "idempotency_keys" "TRUE" "created_at" cutoff)
        (delete-older! ds context "external_message_keys" "TRUE" "created_at" cutoff)))
   :resolved-deadlines
   ;; A pending or firing deadline is never touched.
   (fn [ds context cutoff]
     (delete-older! ds context "deadlines" "status NOT IN ('pending', 'firing')" "resolved_at" cutoff))})

(defn sweep!
  "Deletes, in every bounded context, what `target` (`:idempotency-keys` or
  `:resolved-deadlines`) names that is older than `retention` at `now`.
  Returns how many rows went. A context that fails is logged and skipped."
  ([ds target retention] (sweep! ds target retention (Instant/now)))
  ([ds target ^Duration retention ^Instant now]
   (let [delete! (get targets target)
         c (cutoff now retention)]
     (reduce
      (fn [total {:keys [name]}]
        (try
          (loop [total total]
            (let [n (delete! ds name c)]
              (if (< n batch-size) (+ total n) (recur (+ total n)))))
          (catch Exception e
            (log/warnf e "skilj: %s retention failed in %s" (clojure.core/name target) name)
            total)))
      0
      (db/query ds ["SELECT name FROM bounded_contexts ORDER BY name"])))))

(defn- clamp-ms ^long [^Duration retention ^Duration at-most]
  (max 1000 (.toMillis (if (neg? (compare retention at-most)) retention at-most))))

(defn schedule
  "The worker's plan for the two retention tasks, from the engine options
  `:idempotency-key-retention` and `:deadline-retention` (a Duration, or nil
  to keep forever): `[{:target :retention :first-at-ms :interval-ms}]`, as
  skilj times them. The key sweep waits `min(retention, 1 hour)` after start,
  so recovery after an outage longer than the retention still finds its
  keys, then runs every `min(retention, 1 minute)`. The deadline sweep runs
  at once, then every `min(retention, 1 hour)`. Never more than once a
  second."
  [{:keys [idempotency-key-retention deadline-retention]} ^long start-ms]
  (cond-> []
    idempotency-key-retention
    (conj {:target :idempotency-keys :retention idempotency-key-retention
           :first-at-ms (+ start-ms (.toMillis (if (neg? (compare idempotency-key-retention (Duration/ofHours 1)))
                                                 ^Duration idempotency-key-retention
                                                 (Duration/ofHours 1))))
           :interval-ms (clamp-ms idempotency-key-retention (Duration/ofMinutes 1))})
    deadline-retention
    (conj {:target :resolved-deadlines :retention deadline-retention
           :first-at-ms start-ms
           :interval-ms (clamp-ms deadline-retention (Duration/ofHours 1))})))
