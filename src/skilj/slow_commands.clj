(ns skilj.slow-commands
  "skilj's warnings for a command that is slow to read or to decide
  (docs/architecture.md §203, skilj-core's `slow_command`). What is timed:
  the read before the lock (the snapshot rows and the history decide needs,
  and selecting what it is handed), the first decide on that read, and a
  decide again under the bounded context's lock after a conflict, which
  every other writer there waits for. Each command type warns at most once a
  minute per kind (read or decide); the next warning says how many slow ones
  came in between. The engine's `:slow-command-read-warning` (250 ms) and
  `:slow-command-decide-warning` (10 ms) set the thresholds, nil turning a
  kind off.

  Timed, as skilj times what goes through its command batcher: GraphQL's
  `submitCommand` and `submitCommands`, REST's triggers, the agent endpoint
  and retrying a parked delivery, and in-process `submit!`, `submit-batch!`,
  `trigger!` and `trigger-batch!`. Not a deadline's, a route's or an
  approval's command, nor a dry run, which skilj doesn't time either."
  (:require [clojure.tools.logging :as log]))

(def default-read-warning
  "skilj's `DEFAULT_SLOW_READ_WARNING`: above every read of a cheap command in
  skilj's throughput bench at any load, below reading one account's whole
  history at 80 callers."
  (java.time.Duration/ofMillis 250))

(def default-decide-warning
  "skilj's `DEFAULT_SLOW_DECIDE_WARNING`, about twice the slowest decide in
  skilj's bench."
  (java.time.Duration/ofMillis 10))

(def ^:private interval-nanos
  "At most one warning of a kind per command type this often."
  60000000000)

(defn- threshold-nanos [options k default]
  (let [v (get options k default)]
    (cond
      (nil? v) nil
      (instance? java.time.Duration v) (.toNanos ^java.time.Duration v)
      :else (throw (ex-info (str k " is a java.time.Duration, or nil to never warn")
                            {:skilj/error :invalid-config k v})))))

(defn warnings
  "The thresholds from `start!`'s options and the engine's own once-a-minute
  bookkeeping: absent means skilj's default, nil never warns."
  [options]
  {:read (threshold-nanos options :slow-command-read-warning default-read-warning)
   :decide (threshold-nanos options :slow-command-decide-warning default-decide-warning)
   :warned (atom {})})

(defn due
  "skilj's `due`: records one slow read or decide for `k` at `now` (nanos) in
  the bookkeeping map `warned`. Returns `[warned' more]`, `more` being the
  slow ones since the last warning when one is due, else nil."
  [warned k now]
  (if-let [{:keys [at since]} (get warned k)]
    (if (< (- now at) interval-nanos)
      [(assoc warned k {:at at :since (inc since)}) nil]
      [(assoc warned k {:at now :since 0}) since])
    [(assoc warned k {:at now :since 0}) 0]))

(defn- due! [{:keys [warned]} context command-type kind]
  (let [now (System/nanoTime)
        result (volatile! nil)]
    (swap! warned (fn [m] (let [[m' more] (due m [context command-type kind] now)]
                            (vreset! result more)
                            m')))
    @result))

(defn- millis [nanos] (quot nanos 1000000))

(defn note-decide!
  "One decide that took `nanos`, on `events` events: the first one on the
  read, or one again under the lock (`under-lock?`)."
  [w context command-type nanos events under-lock?]
  (when-let [threshold (:decide w)]
    (when (> nanos threshold)
      (when-let [more (due! w context command-type :decide)]
        (log/warnf (str "skilj: a command's decide was slow (docs/architecture.md §203) in %s: %s took %d ms"
                        " deciding on %d events%s (warn at %d ms, %d more since the last warning). decide runs"
                        " again under the bounded context's lock after a conflict, holding up every other command"
                        " there. With many events decided on, narrow them: a :consistency-query, a snapshot item,"
                        " or (skilj/nothing). With few, look at the work decide itself does."
                        " start!'s :slow-command-decide-warning sets the threshold")
                   context command-type (millis nanos) events (if under-lock? " under the lock" "")
                   (millis threshold) more)))))

(defn note-resolved!
  "The optimistic half of a command: its read before the lock, `read-nanos`
  reading `events-read` events, then its first decide, `decide-nanos` on
  `events-decided-on`."
  [w context command-type read-nanos events-read decide-nanos events-decided-on]
  (when w
    (when-let [threshold (:read w)]
      (when (> read-nanos threshold)
        (when-let [more (due! w context command-type :read)]
          (log/warnf (str "skilj: a command's read before the lock was slow (docs/architecture.md §203) in %s:"
                          " %s took %d ms reading %d events (warn at %d ms, %d more since the last warning)."
                          " With many events read, narrow what decide reads: a :consistency-query, a snapshot"
                          " item, or (skilj/nothing). With few, the time went to waiting for a pool connection"
                          " or for Postgres. start!'s :slow-command-read-warning sets the threshold")
                     context command-type (millis read-nanos) events-read (millis threshold) more))))
    (note-decide! w context command-type decide-nanos events-decided-on false)))
