(ns skilj.core
  "skilj for Clojure: event sourcing with Dynamic Consistency Boundaries on
  Postgres, in the same database layout as skilj (Rust). Both can run against
  one database - in the same bounded context or in different ones - and an
  application can move from one to the other without migrating data.

    (def app
      (skilj/start!
       {:database-url \"postgres://postgres:postgres@localhost:5432/wallet\"
        :client-id \"wallet-service\"
        :contexts {\"wallet\" wallet/context}}))

    (skilj/submit! app \"wallet\" \"Withdraw\" {:wallet_id \"w1\" :amount 10})

  See README.md for defining a bounded context."
  (:require [skilj.commands :as commands]
            [skilj.context :as context]
            [skilj.db :as db]
            [skilj.events :as events]
            [skilj.ids :as ids]
            [skilj.migrate :as migrate]
            [skilj.projections :as projections]
            [skilj.query :as q]
            [skilj.registry :as registry]
            [skilj.worker :as worker]))

;; Decisions and query items, for decide functions and command types.
(def event commands/event)
(def accept commands/accept)
(def reject commands/reject)
(def nothing
  "A consistency query item matching no event: `:consistency-query
  [(skilj/nothing)]` says decide needs no history."
  q/nothing)

(defn- by-name [defs] (into {} (map (juxt :name identity)) defs))

(defn start!
  "Connects, migrates, creates and registers the declared bounded contexts,
  and starts the background worker.

  Config:
    :database-url / :datasource   a postgres:// or jdbc: URL, a map, or a DataSource
    :contexts                     {\"name\" {:event-types [..] :command-types [..] :projections [..]}}
    :client-id                    recorded as the client of every command (default \"skilj-clj\")
    :application-version          optional integer, skilj's registered_by_version
    :background?                  run the worker (default true)
    :poll-interval-ms             worker poll interval (default 1000)"
  [{:keys [database-url datasource contexts client-id application-version background?
           poll-interval-ms]
    :or {client-id "skilj-clj" background? true poll-interval-ms 1000}}]
  (let [ds (db/datasource (or datasource database-url
                              (throw (ex-info "start! needs :database-url or :datasource"
                                              {:skilj/error :invalid-config}))))]
    (try
      (migrate/migrate! ds)
      (doseq [[name definition] contexts]
        (context/ensure-context! ds name)
        (registry/register-context! ds name definition application-version))
      (migrate/record-schema-level! ds)
      (let [subscriptions (atom {})
            engine {:ds ds
                    :owns-datasource? (nil? datasource)
                    :client-id client-id
                    :instance-id (ids/token-id)
                    :contexts contexts
                    :subscriptions subscriptions}]
        (assoc engine :stop-worker
               (when background?
                 (worker/start! {:ds ds :contexts contexts :subscriptions subscriptions
                                 :poll-interval-ms poll-interval-ms}))))
      (catch Throwable t
        (when (nil? datasource) (db/close-datasource ds))
        (throw t)))))

(defn stop!
  "Stops the worker and closes the pool start! opened."
  [{:keys [stop-worker ds owns-datasource?]}]
  (when stop-worker (stop-worker))
  (when owns-datasource? (db/close-datasource ds)))

(defn- context-def [engine context]
  (or (get-in engine [:contexts context])
      (throw (ex-info (str "bounded context " context " isn't declared")
                      {:skilj/error :unknown-bounded-context :bounded-context context}))))

(defn submit!
  "Submits a command of a declared command type. `opts`: `:idempotency-key`,
  `:correlation-id`, `:causation-id`, `:client-id`.

  Returns `{:outcome :accepted :command .. :events [..]}`,
  `{:outcome :rejected :kind .. :reason .. :matching-events [..]}` or
  `{:outcome :deduplicated :sequences [..]}`; throws ex-info with a
  `:skilj/error` key for anything that isn't a decision (invalid payload,
  unregistered type, ...)."
  ([engine context command-type payload] (submit! engine context command-type payload {}))
  ([engine context command-type payload opts]
   (let [{cmds :command-types projs :projections} (context-def engine context)
         definition (or (get (by-name cmds) command-type)
                        (throw (ex-info (str "command type " command-type " isn't declared in " context)
                                        {:skilj/error :unknown-command-type :command-type command-type})))]
     (commands/submit! (:ds engine) context command-type payload definition
                       (merge {:client-id (:client-id engine)
                               :instance-id (:instance-id engine)
                               :sync-projections (by-name (filter :sync projs))}
                              opts)))))

(defn events
  "Events of a bounded context in sequence order. `opts`: `:after`
  (exclusive, default -1), `:limit` (default 1000), `:types`."
  ([engine context] (events engine context {}))
  ([engine context opts] (events/read-events (:ds engine) context opts)))

(defn matching-events
  "The events a query selects, e.g. `[{:event-types [\"Deposited\"] :tags
  [{:key \"wallet\" :value \"w1\"}]}]`, in sequence order."
  [engine context query]
  (q/select-matching query (events/matching (:ds engine) context query)))

(defn latest-sequence [engine context]
  (events/latest-sequence (:ds engine) context))

(defn projection
  "One projection instance's `{:state .. :as-of-sequence ..}`, or nil.
  `key` is \"\" for a projection without keys."
  ([engine context projection-name] (projection engine context projection-name ""))
  ([engine context projection-name key]
   (projections/state (:ds engine) context projection-name key)))

(defn catch-up!
  "Catches up every declared async projection and building rebuild now, and
  promotes each rebuild that is then caught up, rather than waiting for the
  worker."
  [engine]
  (doseq [[context {projs :projections}] (:contexts engine)
          p projs]
    (when-not (:sync p)
      (while (pos? (projections/catch-up! (:ds engine) context p))))
    (projections/advance-rebuild! (:ds engine) context p)))

(defn projection-rebuilds
  "The projection's rebuilds: `{:pending .. :building ..}`, each nil or
  `{:schema :schema-version :sync :consumes :caught-up-to}`. A registration
  stages a pending one when a projection's definition changes in a way its
  content can't follow; see `rebuild-projection!`."
  [engine context projection-name]
  (projections/rebuilds (:ds engine) context projection-name))

(defn rebuild-projection!
  "Starts the projection's pending rebuild (skilj's RebuildProjection): it
  replays the bounded context's stream under the staged definition in the
  background, and is promoted to be the live projection once it is caught
  up. Until then the projection answers as before, from its live content.
  Starting it again while it builds restarts it. Throws ex-info with
  `:skilj/error :no-projection-rebuild-staged` when nothing is pending.
  In-process, so without access checks."
  [engine context projection-name]
  (projections/rebuild! (:ds engine) context projection-name))

(defn discard-projection-rebuild!
  "Drops the projection's pending rebuild (skilj's DiscardProjectionRebuild);
  the live projection keeps its definition. While this instance declares a
  schema other than the live one, its live fold stays paused. Throws ex-info
  with `:skilj/error :no-projection-rebuild-staged` when nothing is pending.
  In-process, so without access checks."
  [engine context projection-name]
  (projections/discard-rebuild! (:ds engine) context projection-name))

(defn subscribe!
  "Calls `(handler event)` for every event of `context`, in order, on the
  worker thread - events written by any instance, Rust or Clojure. `:from`
  is `:beginning`, `:latest` (default) or a sequence to start after. Returns
  a function that unsubscribes."
  ([engine context handler] (subscribe! engine context handler {}))
  ([engine context handler {:keys [from] :or {from :latest}}]
   (when-not (:stop-worker engine)
     (throw (ex-info "subscriptions need the background worker" {:skilj/error :no-worker})))
   (let [id (ids/token-id)
         position (atom (case from
                          :beginning -1
                          :latest (events/latest-sequence (:ds engine) context)
                          (long from)))]
     (swap! (:subscriptions engine) assoc id {:context context :handler handler :position position})
     (fn [] (swap! (:subscriptions engine) dissoc id)))))
