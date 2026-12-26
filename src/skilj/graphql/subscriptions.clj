(ns skilj.graphql.subscriptions
  "skilj-graphql's subscriptions: `allEvents`, `eventsByType` and
  `projectionUpdates`. Each root field checks what skilj checks when it is
  subscribed to, then answers with a reactive-streams Publisher that
  graphql-java maps through the selection set.

  Delivery reads the event store itself: every subscription keeps the last
  sequence it processed and reads on from there whenever the bounded
  context may have moved - a `skilj_events` notification from any instance,
  Rust or Clojure, or at least every second. So events arrive in sequence
  order, each once, with nothing skipped (docs/architecture.md §84, §90),
  and a slow subscriber is never cut off. Each batch checks the grant again:
  one revoked meanwhile ends the subscription with `grant_not_active`, as
  skilj ends it."
  (:require [clojure.tools.logging :as log]
            [skilj.db :as db]
            [skilj.events :as events]
            [skilj.filters :as filters]
            [skilj.graphql :as g]
            [skilj.graphql.limits :as limits]
            [skilj.graphql.resolvers :as r]
            [skilj.json :as json]
            [skilj.projections :as projections]
            [skilj.reads :as reads])
  (:import (java.sql Connection)
           (java.util.concurrent ExecutorService Executors ThreadFactory)
           (org.postgresql PGConnection PGNotification)
           (org.reactivestreams Publisher Subscriber Subscription)))

(defn- ds [ctx] (get-in ctx [:engine :ds]))

;; --- waking subscriptions -------------------------------------------------------------

(defonce ^:private pumps (atom {}))

(defn- daemon-factory [prefix]
  (let [n (atom 0)]
    (reify ThreadFactory
      (newThread [_ r] (doto (Thread. ^Runnable r (str prefix "-" (swap! n inc))) (.setDaemon true))))))

(defonce ^:private ^ExecutorService delivery-pool
  (Executors/newFixedThreadPool 8 (daemon-factory "skilj-subscription")))

(defn- start-pump!
  "The engine's listener: wakes the subscriptions of a bounded context when
  a `skilj_events` notification names it, and every subscription each
  second."
  [engine]
  (let [listeners (atom {})
        running (atom true)
        wake! (fn [context] (doseq [[_ {c :context f :wake}] @listeners] (when (or (nil? context) (= c context)) (f))))
        thread (Thread.
                (fn []
                  (while @running
                    (try
                      (with-open [^Connection conn (.getConnection ^javax.sql.DataSource (:ds engine))]
                        (.setAutoCommit conn true)
                        (with-open [st (.createStatement conn)] (.execute st "LISTEN skilj_events"))
                        (while @running
                          (let [ns (.getNotifications ^PGConnection (.unwrap conn PGConnection) (int 1000))]
                            (if (seq ns)
                              (doseq [c (into #{} (keep (fn [^PGNotification n]
                                                          (when (= "skilj_events" (.getName n))
                                                            (get (json/read-str (.getParameter n)) "bounded_context"))))
                                              ns)]
                                (wake! c))
                              (wake! nil)))))
                      (catch Exception e
                        (when @running
                          (log/warn e "skilj: the GraphQL subscription listener lost its connection; reconnecting")
                          (try (Thread/sleep 1000) (catch InterruptedException _ (reset! running false))))))))
                "skilj-subscription-listener")]
    (.setDaemon thread true)
    (.start thread)
    {:listeners listeners :stop (fn [] (reset! running false) (.interrupt thread))}))

(defn- listen!
  "Calls `wake` when `context` may have new events; returns a function that
  stops it."
  [engine context wake]
  (let [k (:instance-id engine)
        pump (or (get @pumps k)
                 (get (swap! pumps (fn [m] (if (contains? m k) m (assoc m k (start-pump! engine))))) k))
        id (Object.)]
    (swap! (:listeners pump) assoc id {:context context :wake wake})
    (fn [] (swap! (:listeners pump) dissoc id))))

(defn stop!
  "Stops the engine's subscription listener, when it has one."
  [engine]
  (when-let [pump (get @pumps (:instance-id engine))]
    ((:stop pump))
    (swap! pumps dissoc (:instance-id engine))))

;; --- publishers -----------------------------------------------------------------------

(defn- publisher
  "A Publisher whose subscriber is fed by `step`, called (one at a time, on
  the delivery pool) on subscription and whenever the bounded context may
  have moved: `(step emit!)` emits items with `emit!` and returns false to
  end the stream. An exception from `step` ends it with that error.
  `cleanup` runs once the stream ends or is cancelled."
  [engine context step cleanup]
  (reify Publisher
    (subscribe [_ subscriber]
      (let [^Subscriber subscriber subscriber
            done (atom false)
            running (atom false)
            again (atom false)
            stop-listening (atom nil)
            finish! (fn [] (when (compare-and-set! done false true)
                             (some-> @stop-listening (apply []))
                             (cleanup)))
            run (fn run []
                  (try
                    (reset! again false)
                    (when-not @done
                      (when-not (step (fn [item] (when-not @done (.onNext subscriber item))))
                        (finish!)
                        (.onComplete subscriber)))
                    (catch Throwable t
                      (when-not @done
                        (finish!)
                        (.onError subscriber t)))
                    (finally
                      (reset! running false)
                      (when (and @again (not @done) (compare-and-set! running false true))
                        (.submit delivery-pool ^Runnable run)))))
            wake (fn []
                   (reset! again true)
                   (when (and (not @done) (compare-and-set! running false true))
                     (.submit delivery-pool ^Runnable run)))]
        (.onSubscribe subscriber (reify Subscription
                                   (request [_ _])
                                   (cancel [_] (finish!))))
        (reset! stop-listening (listen! engine context wake))
        (wake)))))

;; --- the event subscriptions ----------------------------------------------------------

(defn- slot!
  "skilj's `acquire_subscription_slot`: a place among the connection's
  running subscriptions (a WebSocket connection's `:slots` atom); returns
  the function that frees it."
  [ctx]
  (if-let [slots (get-in ctx [:connection :slots])]
    (let [max (:max-subscriptions-per-connection (limits/of (:engine ctx)))
          [old _] (swap-vals! slots #(if (< % max) (inc %) %))]
      (when (>= old max)
        (throw (g/coded-error "too_many_subscriptions"
                              (str "this connection already has " old " subscriptions running; at most " max
                                   " are allowed - complete one first"))))
      (let [freed (atom false)] (fn [] (when (compare-and-set! freed false true) (swap! slots dec)))))
    (fn [])))

(defn start-position
  "skilj's `resolve_start`: `fromSequence` (checked against the epoch and
  the latest committed sequence) or the latest sequence."
  [ctx context from-sequence epoch]
  (let [latest (events/latest-sequence (ds ctx) context)]
    (when epoch (reads/require-epoch! epoch (reads/current-epoch (ds ctx))))
    (when (and from-sequence (> from-sequence latest))
      (throw (g/coded-error "from_sequence_not_committed"
                            (str "fromSequence " from-sequence " is past the latest committed sequence " latest " of "
                                 (json/write-ordered context)
                                 " - pass a sequence already read, or omit it to start from now"))))
    (or from-sequence latest)))

(defn active-context! [ctx context]
  (when-not (= "active" (:status (db/query-one (ds ctx) ["SELECT status FROM bounded_contexts WHERE name = ?" context])))
    (throw (ex-info "archived" {:skilj/error :bounded-context-archived}))))

(defn- fresh-grant!
  "The caller's grant as it stands now; ends the subscription when it is
  gone."
  [ctx context]
  (or (r/read-grant-of ctx context)
      (throw (r/grant-not-active))))

(defn shown-events
  "The events of `evs` (of `context`, as `skilj.events/read-events` gives
  them) that the grant `gr` reaches, in order: every one without a scope,
  else those of a type without an owner tag and those carrying the scope's
  owner tag. Each as `[event rendered protections]`, `rendered` its payload
  as the grant may see it and `protections` its type's."
  [ctx context gr evs]
  (when (seq evs)
    (let [prot (r/event-type-protections (ds ctx) context)
          grants (r/grantee-grants (ds ctx) context (:role-id gr))
          scope (:scope gr)]
      (into []
            (keep (fn [e]
                    (let [p (prot (:event-type e))
                          owner (:owner p)]
                      (when (or (nil? scope) (nil? owner)
                                (some #(and (= owner (:key %)) (= scope (:value %))) (:tags e)))
                        [e (r/render-event ctx gr context grants
                                           {:payload (:payload-json e)
                                            :metadata_client_id (get-in e [:metadata :client-id])
                                            :sequence (:sequence e)
                                            :protections p})
                         p]))))
            evs))))

(defn- event-stream
  "The Publisher of the QueriedEvents of `context` after `start` that
  `selects?` picks, as the grant of the moment may see them."
  [ctx context start selects? free-slot]
  (let [position (atom start)
        limit (max 1 (get-in ctx [:engine :max-events-per-read] 1000))]
    (publisher
     (:engine ctx) context
     (fn [emit!]
       (let [_ (fresh-grant! ctx context)]
           (loop []
             (let [batch (events/read-events (ds ctx) context {:after @position :limit limit})]
               (when (seq batch)
                 (let [selected (filter selects? batch)]
                   (when (seq selected)
                     (doseq [[e rendered] (shown-events ctx context (fresh-grant! ctx context) selected)]
                       (emit! {"sequence" (:sequence e) "payload" rendered
                               "blobs" (r/blob-references rendered)}))))
                 (reset! position (:sequence (peek batch)))
                 (when (= limit (count batch)) (recur)))))
           true))
     free-slot)))

(defn- with-location
  "The error a stream ends with, located at the subscription field as
  async-graphql locates it."
  [env ^Throwable t]
  (let [^graphql.schema.DataFetchingEnvironment env env
        loc (some-> env .getField .getSourceLocation)
        path (some-> env .getExecutionStepInfo .getPath .toList vec)]
    (ex-info (.getMessage t) (assoc (or (ex-data t) {}) :skilj.graphql/location loc :skilj.graphql/path path) t)))

(defn- located-stream [env ^Publisher p]
  (reify Publisher
    (subscribe [_ subscriber]
      (let [^Subscriber subscriber subscriber]
        (.subscribe p (reify Subscriber
                        (onSubscribe [_ s] (.onSubscribe subscriber s))
                        (onNext [_ x] (.onNext subscriber x))
                        (onError [_ t] (.onError subscriber (with-location env t)))
                        (onComplete [_] (.onComplete subscriber))))))))

(def ^:private operators
  {"EQUALS" :equals "CONTAINS" :contains "IS_LIKE" :is-like "GREATER_THAN" :greater-than "LESS_THAN" :less-than
   "NEAR" :near "SIMILAR_COLOR" :similar-color "IN_SUBNET" :in-subnet "IN" :in})

(r/resolve! "allEvents"
  (fn [ctx {:strs [boundedContext eventTypes fromSequence epoch]} env]
    (r/read-grant! ctx boundedContext)
    (let [types (vec (distinct eventTypes))]
      (doseq [t types]
        (when-not (r/event-type-row (ds ctx) boundedContext t) (throw (r/not-found "EventType" t))))
      (let [start (start-position ctx boundedContext fromSequence epoch)
            _ (active-context! ctx boundedContext)
            free (slot! ctx)
            types (set types)]
        (located-stream env (event-stream ctx boundedContext start
                                          (fn [e] (or (empty? types) (contains? types (:event-type e))))
                                          free))))))

(r/resolve! "eventsByType"
  (fn [ctx {:strs [boundedContext eventType filters fromSequence epoch]} env]
    (r/read-grant! ctx boundedContext)
    (let [row (or (r/event-type-row (ds ctx) boundedContext eventType) (throw (r/not-found "EventType" eventType)))
          filters (mapv (fn [{:strs [field operator value]}] {:field field :operator (operators (str operator)) :value value})
                        filters)
          start (start-position ctx boundedContext fromSequence epoch)]
      (active-context! ctx boundedContext)
      (when-not (filters/valid? (:schema row) filters)
        (throw (ex-info "filter" {:skilj/error :invalid-filter})))
      (located-stream env (event-stream ctx boundedContext start
                                        (fn [e] (and (= eventType (:event-type e))
                                                     (filters/matches? (:payload-json e) filters)))
                                        (slot! ctx))))))

;; --- projection updates ---------------------------------------------------------------

(r/resolve! "projectionUpdates"
  (fn [ctx {:strs [boundedContext name key]} env]
    (let [gr (r/read-grant! ctx boundedContext)
          _ (r/require-admitted! ctx boundedContext name)
          key (or key "")
          _ (or (r/projection-row (ds ctx) boundedContext name) (throw (r/not-found "Projection" name)))
          position (atom (events/latest-sequence (ds ctx) boundedContext))
          initial (r/fetch-projection ctx gr boundedContext name key nil)
          free (slot! ctx)
          first? (atom true)]
      (located-stream
       env
       (publisher
        (:engine ctx) boundedContext
        (fn [emit!]
            (if (compare-and-set! first? true false)
              (do (emit! initial) true)
              (let [declared (r/declared-projection ctx boundedContext name)]
                (loop []
                  (let [batch (events/read-events (ds ctx) boundedContext {:after @position :limit 500})]
                    (doseq [e batch]
                      (reset! position (:sequence e))
                      (when-not declared
                        (throw (g/uncoded-error "projection is no longer registered")))
                      (when (some #{key} (projections/instance-keys declared e))
                        (emit! (r/fetch-projection ctx (fresh-grant! ctx boundedContext) boundedContext name key
                                                   (:sequence e)))))
                    (when (= 500 (count batch)) (recur))))
                (fresh-grant! ctx boundedContext)
                true)))
        free)))))
