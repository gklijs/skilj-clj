(ns skilj.events
  "Reading events. Tag reads go through `event_tag_refs`, the index skilj's
  trigger maintains for every insert - Rust's or this port's."
  (:require [clojure.string :as str]
            [skilj.db :as db]
            [skilj.json :as json]
            [skilj.query :as q])
  (:import (java.time Instant OffsetDateTime ZoneOffset)))

(def ^:private columns
  "sequence, event_type_name, payload, metadata_type, metadata_version,
   metadata_client_id, metadata_created_at, metadata_correlation_id,
   metadata_causation_id, tags::text AS tags, origin_kind,
   origin_source_content, origin_source_context, origin_command_id")

(defn row->event
  "An `events` row as the map handed to application code."
  [context row]
  {:bounded-context context
   :sequence (:sequence row)
   :event-type (:event_type_name row)
   :payload (json/read-keywordized (:payload row))
   :payload-json (:payload row)
   :tags (mapv q/json->tag (json/read-str (:tags row)))
   :metadata {:type (:metadata_type row)
              :version (:metadata_version row)
              :client-id (:metadata_client_id row)
              :created-at (db/->instant (:metadata_created_at row))
              :correlation-id (:metadata_correlation_id row)
              :causation-id (:metadata_causation_id row)}
   :origin (cond-> {:kind (:origin_kind row)}
             (:origin_command_id row) (assoc :command-id (:origin_command_id row))
             (:origin_source_content row) (assoc :source-content (:origin_source_content row))
             (:origin_source_context row) (assoc :source-context (:origin_source_context row)))})

(defn- strings [xs] (into-array String xs))

(defn- item-sequences-sql
  "SQL and params selecting the sequences (highest first) of the events
  matching one query item within (after, up-to]."
  [schema {:keys [event-types tags latest]} after up-to]
  (let [typed (seq event-types)
        limit (when latest " LIMIT ?")]
    (cond
      (seq tags)
      (let [one (str "SELECT r.sequence FROM " schema ".event_tag_refs r"
                     " WHERE r.tag_id = " schema ".event_tag_id(?::text, ?::text)"
                     (when typed " AND r.event_type_name = ANY(?::text[])")
                     " AND r.sequence > ? AND r.sequence <= ?")
            params (fn [{:keys [key value]}]
                     (cond-> [key value] typed (conj (strings event-types))
                             true (conj after up-to)))]
        (into [(str "SELECT sequence FROM (" (str/join " INTERSECT " (repeat (count tags) one))
                    ") s ORDER BY sequence DESC" limit)]
              (cond-> (vec (mapcat params tags)) latest (conj latest))))

      typed
      (cond-> [(str "SELECT sequence FROM " schema ".events"
                    " WHERE event_type_name = ANY(?::text[]) AND sequence > ? AND sequence <= ?"
                    " ORDER BY sequence DESC" limit)
               (strings event-types) after up-to]
        latest (conj latest))

      :else nil)))

(defn by-sequences
  "The events at `sequences`, in sequence order."
  [connectable context sequences]
  (if (empty? sequences)
    []
    (mapv #(row->event context %)
          (db/query connectable
                    [(str "SELECT " columns " FROM " (db/schema-ident context)
                          ".events WHERE sequence = ANY(?::bigint[]) ORDER BY sequence")
                     (into-array Long (map long sequences))]))))

(defn matching
  "The events matching any item of `query`, in sequence order, within
  (`:after`, `:up-to`]. An item with `:latest` contributes only its last that
  many; pass items without `:latest` to get every match. `:afters`, one
  position per item, starts each item after its own position instead - a
  snapshot item after its state's (skilj's `list_events_matching_items_with_bc`)."
  [connectable context query & [{:keys [after afters up-to] :or {after -1 up-to Long/MAX_VALUE}}]]
  (let [schema (db/schema-ident context)
        afters (or afters (repeat after))
        sequences (into (sorted-set)
                        (comp (keep (fn [[item item-after]] (item-sequences-sql schema item item-after up-to)))
                              (mapcat #(db/query connectable %))
                              (map :sequence))
                        (map vector query afters))]
    (by-sequences connectable context sequences)))

(defn select-events
  "The events a `WHERE ...` clause (and `params`) selects from the bounded
  context's events, in the clause's order."
  [connectable context where params]
  (mapv #(row->event context %)
        (db/query connectable (into [(str "SELECT " columns " FROM " (db/schema-ident context) ".events " where)]
                                    params))))

(defn read-events
  "Events of a bounded context in sequence order: after `:after` (exclusive),
  at most `:limit`, optionally only of `:types`."
  [connectable context {:keys [after limit types] :or {after -1 limit 1000}}]
  (let [schema (db/schema-ident context)]
    (mapv #(row->event context %)
          (db/query connectable
                    (if (seq types)
                      [(str "SELECT " columns " FROM " schema ".events"
                            " WHERE sequence > ? AND event_type_name = ANY(?::text[])"
                            " ORDER BY sequence LIMIT ?")
                       after (strings types) limit]
                      [(str "SELECT " columns " FROM " schema ".events"
                            " WHERE sequence > ? ORDER BY sequence LIMIT ?")
                       after limit])))))

(defn insert-event!
  "Inserts one event, as handed to application code (see `row->event`), with
  the row's `metadata_*`, `tags` and `origin_*` columns as skilj writes them.
  Doesn't move the bounded context's sequence; the caller holds its lock."
  [tx context {:keys [sequence event-type payload-json tags metadata origin]}]
  (let [{:keys [version client-id created-at correlation-id causation-id]} metadata]
    (db/execute! tx [(str "INSERT INTO " (db/schema-ident context) ".events (sequence, event_type_name,"
                          " payload, metadata_type, metadata_version, metadata_client_id,"
                          " metadata_created_at, metadata_correlation_id, metadata_causation_id,"
                          " tags, origin_kind, origin_command_id, origin_source_content,"
                          " origin_source_context) VALUES (?,?,?,?,?,?,?,?,?,?::jsonb,?,?,?,?)")
                     sequence event-type payload-json (:type metadata event-type) version client-id
                     (OffsetDateTime/ofInstant ^Instant created-at ZoneOffset/UTC)
                     correlation-id causation-id (json/write-str (mapv q/tag->json tags))
                     (:kind origin) (:command-id origin) (:source-content origin)
                     (:source-context origin)])))

(defn latest-sequence
  "The highest sequence committed in the bounded context, -1 for none."
  [connectable context]
  (:next_value (db/query-one connectable [(str "SELECT next_value FROM "
                                               (db/schema-ident context) ".sequence")])))

(defn notify-appended!
  "skilj's `skilj_events` notification for each event, so subscribers on every
  instance - Rust or Clojure - pick it up. Sent after the commit and skipped
  when the notification queue is 80% full, as skilj does."
  [connectable context sequences instance-id]
  (let [payloads (->> sequences
                      (map #(json/write-str {:bounded_context context :sequence %
                                             :origin_instance_id instance-id}))
                      (filter #(< (count (.getBytes ^String % "UTF-8")) 8000)))]
    (when (seq payloads)
      (db/query-one connectable
                    ["WITH gate AS MATERIALIZED (SELECT pg_notification_queue_usage() < 0.8 AS ok)
                      SELECT gate.ok, CASE WHEN gate.ok THEN
                        (SELECT count(*) FROM unnest(?::text[]) AS u(payload)
                         CROSS JOIN LATERAL pg_notify('skilj_events', u.payload))
                      ELSE 0 END AS sent FROM gate"
                     (strings payloads)]))))
