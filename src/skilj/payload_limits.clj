(ns skilj.payload-limits
  "skilj's payload limits (docs/architecture.md §238): a payload larger than
  the bounded context's maximum is refused (`:payload-too-large`), one larger
  than its warning threshold is stored and logged, at most once a minute per
  type. The engine's limits (`:max-payload-bytes`, `:warn-payload-bytes`) are
  the base; a bounded context's `sequence` row may override either, as
  skilj's `SetPayloadLimits` stores it. Sizes are of the payload as stored,
  after encryption, in UTF-8 bytes."
  (:require [clojure.tools.logging :as log]
            [skilj.db :as db]))

(def default-max-payload-bytes (* 256 1024))
(def default-warn-payload-bytes (* 64 1024))

(defn base
  "The engine's own limits from `start!` options, as skilj's
  `PayloadLimits::new(max)` derives them: the warning defaults to 64 KiB, only
  when that is below the maximum."
  [{:keys [max-payload-bytes warn-payload-bytes] :as options}]
  (let [max (or max-payload-bytes default-max-payload-bytes)]
    {:max max
     :warn (if (contains? options :warn-payload-bytes)
             warn-payload-bytes
             (when (< default-warn-payload-bytes max) default-warn-payload-bytes))}))

(defn stored
  "The bounded context's stored overrides `{:max :warn}` (nil when unset).
  Read through `to_jsonb`, so a context provisioned before the columns
  existed reads as none."
  [connectable context]
  (let [r (db/query-one connectable [(str "SELECT (to_jsonb(s) ->> 'max_payload_bytes')::bigint AS max,"
                                          " (to_jsonb(s) ->> 'warn_payload_bytes')::bigint AS warn FROM "
                                          (db/schema-ident context) ".sequence s")])]
    {:max (:max r) :warn (:warn r)}))

(defn effective
  "skilj's `PayloadLimits::overridden`: the base with the stored overrides
  applied, a negative one reading as 0."
  [base {:keys [max warn]}]
  (let [bytes #(clojure.core/max 0 (long %))]
    {:max (if (some? max) (bytes max) (:max base))
     :warn (if (some? warn) (bytes warn) (:warn base))}))

(defn for-context
  "The limits in force for the bounded context, read with `connectable`."
  [engine-or-base connectable context]
  (effective (or (:payload-limits engine-or-base) engine-or-base) (stored connectable context)))

(defonce ^:private warned (atom {}))

(defn- warning-due
  "How many large payloads of the kind and type went unlogged since the last
  warning, when a minute has passed since it; else nil."
  [context kind type-name]
  (let [k [context kind type-name]
        now (System/nanoTime)
        [old _] (swap-vals! warned
                            (fn [m]
                              (let [{:keys [at since]} (get m k)]
                                (if (or (nil? at) (>= (- now at) 60000000000))
                                  (assoc m k {:at now :since 0})
                                  (assoc m k {:at at :since (inc since)})))))
        {:keys [at since]} (get old k)]
    (when (or (nil? at) (>= (- now at) 60000000000))
      (or since 0))))

(def ^:private kind-names
  {:command "command payload" :event "event payload" :source-content "external event source content"})

(defn check!
  "Refuses `payload` (a string) when larger than the limits allow; logs it
  when larger than the warning threshold."
  [{:keys [max warn]} context kind type-name ^String payload]
  (when payload
    (let [size (alength (.getBytes payload "UTF-8"))]
      (when (> size max)
        (throw (ex-info (str "this " (kind-names kind) " is " size " bytes; this bounded context stores at most "
                             max " bytes per payload")
                        {:skilj/error :payload-too-large :kind (kind-names kind) :size size :limit max})))
      (when (and warn (> size warn))
        (when-let [more (warning-due context kind type-name)]
          (log/warnf (str "skilj: a large payload was stored (docs/architecture.md §238) in %s: %s of %s, %d bytes"
                          " (warn at %d, max %d, %d more since the last warning). Every consistency query and"
                          " replay that matches it reads it whole; a document belongs in a blob, with a fact"
                          " about it in the event")
                     context (kind-names kind) type-name size warn max more))))))

(defn check-event!
  "`check!` for an event row's payload and, for an external event, its
  source content."
  [limits context {:keys [event-type payload-json origin]}]
  (check! limits context :event event-type payload-json)
  (when (= "external_triggered" (:kind origin))
    (check! limits context :source-content event-type (:source-content origin))))
