(ns skilj.worker
  "One background thread per engine: it LISTENs on `skilj_events` (sent by
  every skilj instance, Rust or Clojure, after each write), raises scheduled
  event types, catches up async projections, building rebuilds and
  snapshots, promotes caught-up rebuilds, and feeds subscriptions.
  Notifications are only a wake-up - the thread also polls, so a lost
  notification delays nothing for long."
  (:require [clojure.tools.logging :as log]
            [skilj.db :as db]
            [skilj.events :as events]
            [skilj.json :as json]
            [skilj.projections :as projections]
            [skilj.retention :as retention]
            [skilj.scheduler :as scheduler]
            [skilj.snapshots :as snapshots]
            [skilj.upgrade :as upgrade])
  (:import (java.sql Connection)
           (java.time Instant)
           (org.postgresql PGConnection PGNotification)))

(defn- drain-notifications
  "Waits up to `timeout-ms` for notifications; the bounded contexts they name."
  [^Connection conn timeout-ms]
  (let [pg (.unwrap conn PGConnection)
        ns (.getNotifications pg (int timeout-ms))]
    (into #{}
          (keep (fn [^PGNotification n]
                  (when (= "skilj_events" (.getName n))
                    (get (json/read-str (.getParameter n)) "bounded_context"))))
          ns)))

(defn- catch-up-projections!
  "Catches up the declared async projections, and the building rebuilds of
  every declared projection, promoting each rebuild once it is caught up."
  [ds contexts]
  (doseq [[context {:keys [projections]}] contexts
          p projections]
    (try
      (when-not (:sync p)
        (while (pos? (projections/catch-up! ds context p))))
      (projections/advance-rebuild! ds context p)
      (catch Exception e
        (log/warnf e "skilj: catching up projection %s/%s failed" context (:name p))))))

(defn- catch-up-snapshots!
  "Catches up the declared snapshots of each bounded context."
  [ds contexts]
  (doseq [[context {:keys [snapshots]}] contexts
          :when (seq snapshots)]
    (try
      (while (pos? (snapshots/catch-up! ds context snapshots)))
      (catch Exception e
        (log/warnf e "skilj: catching up the snapshots of %s failed" context)))))

(defn- with-tenants
  "The declared contexts and every tenant created from one of them, each
  tenant with its template's declaration."
  [ds contexts]
  (into contexts
        (keep (fn [{:keys [name dispatch_template]}]
                (when-let [d (and (not (contains? contexts name)) (get contexts dispatch_template))]
                  [name d])))
        (when (seq contexts)
          (try (db/query ds ["SELECT name, dispatch_template FROM bounded_contexts
                              WHERE dispatch_template = ANY(?::text[]) AND status = 'active'"
                             (into-array String (keys contexts))])
               (catch Exception _ nil)))))

(defn- feed-subscriptions!
  "Hands each subscription the events after its position. One with a `:view`
  (a caller's, see `skilj.caller-reads`) gets each batch through it, called
  every tick, also without new events: `(view batch)` gives `[event shown]`
  pairs, `shown` nil for an event the caller doesn't get, or throws. A throw
  marked `:skilj/subscription-ended` ends the subscription, handing the
  exception to its `:on-end`; any other is retried from the failed event."
  [ds subscriptions]
  (doseq [[id {:keys [context handler position view on-end]}] @subscriptions]
    (try
      (loop []
        (let [batch (events/read-events ds context {:after @position :limit 500})]
          (doseq [[e shown] (if view (view batch) (map vector batch batch))]
            (when shown (handler shown))
            (reset! position (:sequence e)))
          (when (= 500 (count batch)) (recur))))
      (catch Exception e
        (if (:skilj/subscription-ended (ex-data e))
          (when (contains? (first (swap-vals! subscriptions dissoc id)) id)
            (log/infof "skilj: a subscription to %s ended: %s" context (.getMessage e))
            (when on-end
              (try (on-end e)
                   (catch Exception x (log/warn x "skilj: a subscription's :on-end threw")))))
          (log/warnf e "skilj: a subscription to %s failed at sequence %d; retrying" context
                     (inc @position)))))))

(defn- ensure-contexts-current!
  "Every bounded context brought up to date before it's worked on, once per
  process (docs/architecture.md §200): one an older instance created during
  a rolling deploy, after this one's startup patched those it listed."
  [ds]
  (doseq [context (try (upgrade/contexts ds) (catch Exception _ nil))]
    (try (upgrade/ensure-current! ds context)
         (catch Exception e
           (log/warnf e "skilj: bringing bounded context %s's schema up to date failed" (:name context))))))

(def ^:private concurrent-index-interval-ms
  "skilj's `CONCURRENT_INDEX_INTERVAL`."
  60000)

(defn- concurrent-index-tick!
  "skilj's `concurrent_index_tick` (docs/architecture.md §256): the indexes
  left to build or drop concurrently, one bounded context at a time - for
  one an older instance provisioned, or an interrupted build left invalid.
  A failure is the context's: a deadlock or lock timeout is retried next
  tick, a context deleted meanwhile skipped, and one whose tables this
  role doesn't own warned about once (`not-owner`) and left to the
  schema's owner."
  [ds running not-owner]
  (doseq [name (try (upgrade/pending-concurrent-index-work ds)
                    (catch Exception e (log/warn e "skilj: looking for indexes to build concurrently failed") nil))
          :while @running
          :when (not (contains? @not-owner name))]
    (try (upgrade/build-concurrent-indexes! ds name #(not @running))
         (catch Exception e
           (let [^java.sql.SQLException sql (loop [e e] (cond (instance? java.sql.SQLException e) e
                                                              (and e (.getCause ^Throwable e)) (recur (.getCause ^Throwable e))))
                 state (some-> sql .getSQLState)]
             (case state
               ("40P01" "55P03") (log/infof "skilj: concurrent index build for %s retrying next tick: %s" name (ex-message e))
               "42501" (do (log/warnf (str "skilj: this instance's role may not build bounded context %s's indexes;"
                                           " run the migration as the schema owner: %s") name (ex-message e))
                           (swap! not-owner conj name))
               (when (db/query-one ds ["SELECT 1 AS e FROM bounded_contexts WHERE name = ?" name])
                 (log/warnf e "skilj: concurrent index build for %s failed" name))))))))

(defn start!
  "Starts the worker; returns a function that stops it. Scheduled event
  types are raised at most every `:scheduler-interval-ms`."
  [{:keys [ds contexts subscriptions poll-interval-ms scheduler-interval-ms instance-id key-service
          payload-limits tick-deadlines retention collect-blobs blob-collection-interval-ms
          master-keys master-key-interval-ms index-first-wait-ms]
    :or {poll-interval-ms 1000 scheduler-interval-ms 1000}}]
  (let [running (atom true)
        ;; Once a minute (more often only when the grace is shorter), never
        ;; at startup (docs/architecture.md §239).
        next-collection (atom (+ (System/currentTimeMillis) (or blob-collection-interval-ms 60000)))
        run-collection! (fn []
                          (let [t (System/currentTimeMillis)]
                            (when (and collect-blobs (>= t @next-collection))
                              (reset! next-collection (+ t blob-collection-interval-ms))
                              (try (collect-blobs)
                                   (catch Exception e (log/warn e "skilj: blob collection failed"))))))
        ;; skilj checks the master keys as soon as it starts, then every
        ;; check interval.
        next-key-check (atom 0)
        run-master-keys! (fn []
                           (let [t (System/currentTimeMillis)]
                             (when (and master-keys (>= t @next-key-check))
                               (reset! next-key-check (+ t master-key-interval-ms))
                               (try (master-keys)
                                    (catch Exception e (log/warn e "skilj: master key lifecycle check failed; retrying"))))))
        sweeps (mapv (fn [s] (assoc s :next-at (atom (:first-at-ms s))))
                     (retention/schedule retention (System/currentTimeMillis)))
        run-retention! (fn []
                         (doseq [{:keys [target next-at interval-ms] r :retention} sweeps
                                 :let [t (System/currentTimeMillis)]
                                 :when (>= t @next-at)]
                           (reset! next-at (+ t interval-ms))
                           (try (retention/sweep! ds target r)
                                (catch Exception e
                                  (log/warnf e "skilj: the %s retention sweep failed" (name target))))))
        scheduled? (some :schedule (mapcat :event-types (vals contexts)))
        last-scheduled (atom 0)
        run-scheduler! (fn []
                         (let [t (System/currentTimeMillis)]
                           (when (and scheduled? (>= (- t @last-scheduled) scheduler-interval-ms))
                             (reset! last-scheduled t)
                             (scheduler/tick! ds contexts (Instant/now) {:instance-id instance-id
                                                                         :key-service key-service
                                                                         :payload-limits payload-limits}))))
        tick (fn []
               (run-scheduler!)
               (when tick-deadlines
                 (try (tick-deadlines)
                      (catch Exception e (log/warn e "skilj: a deadline tick failed"))))
               (ensure-contexts-current! ds)
               (let [contexts (with-tenants ds contexts)]
                 (catch-up-projections! ds contexts)
                 (catch-up-snapshots! ds contexts))
               (feed-subscriptions! ds subscriptions)
               (run-retention!)
               (run-collection!)
               (run-master-keys!))
        thread
        (Thread.
         (fn []
           (while @running
             (try
               (with-open [^Connection conn (.getConnection ds)]
                 (.setAutoCommit conn true)
                 (with-open [st (.createStatement conn)]
                   (.execute st "LISTEN skilj_events"))
                 (tick)
                 (while @running
                   (drain-notifications conn poll-interval-ms)
                   (tick)))
               (catch InterruptedException _ (reset! running false))
               (catch Exception e
                 (when @running
                   (log/warn e "skilj: background worker lost its connection; reconnecting")
                   (try (Thread/sleep (long poll-interval-ms))
                        (catch InterruptedException _ (reset! running false))))))))
         "skilj-worker")
        ;; A thread of its own, as skilj's concurrent_indexes task: a build
        ;; can take minutes on a large table. In skilj's default mode
        ;; startup just built them, so the first tick waits an interval;
        ;; with :schema-changes :refuse it built none, and it runs at once.
        index-thread
        (Thread.
         (fn []
           (let [not-owner (atom #{})]
             (try
               (Thread/sleep (long (or index-first-wait-ms concurrent-index-interval-ms)))
               (while @running
                 (concurrent-index-tick! ds running not-owner)
                 (Thread/sleep (long concurrent-index-interval-ms)))
               (catch InterruptedException _ nil))))
         "skilj-concurrent-indexes")]
    (doseq [^Thread t [thread index-thread]]
      (.setDaemon t true)
      (.start t))
    (fn []
      (reset! running false)
      (.interrupt thread)
      (.interrupt index-thread)
      (.join thread 5000)
      (.join index-thread 5000))))
