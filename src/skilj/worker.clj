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
            [skilj.snapshots :as snapshots])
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

(defn- feed-subscriptions! [ds subscriptions]
  (doseq [[_ {:keys [context handler position]}] @subscriptions]
    (try
      (loop []
        (let [batch (events/read-events ds context {:after @position :limit 500})]
          (doseq [e batch]
            (handler e)
            (reset! position (:sequence e)))
          (when (= 500 (count batch)) (recur))))
      (catch Exception e
        (log/warnf e "skilj: a subscription to %s failed at sequence %d; retrying" context
                   (inc @position))))))

(defn start!
  "Starts the worker; returns a function that stops it. Scheduled event
  types are raised at most every `:scheduler-interval-ms`."
  [{:keys [ds contexts subscriptions poll-interval-ms scheduler-interval-ms instance-id key-service
          payload-limits tick-deadlines retention collect-blobs blob-collection-interval-ms
          master-keys master-key-interval-ms]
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
         "skilj-worker")]
    (.setDaemon thread true)
    (.start thread)
    (fn []
      (reset! running false)
      (.interrupt thread)
      (.join thread 5000))))
