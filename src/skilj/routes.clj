(ns skilj.routes
  "Cross-context routes (docs/architecture.md §36), as skilj's
  `catch_up_cross_context_route` runs them, on the same tables: one bounded
  context's committed events of a type turned into another's commands. A
  route is declared on its source bounded context:

      {:routes [{:name \"BillOrder\" :on \"OrderPlaced\"
                 :target-context \"billing\" :command-type \"OpenInvoice\"
                 :route (fn [payload] {:order_id (:order_id payload) ..})}]}   ; nil: nothing to do

  Its cursor (`cross_context_route_cursors`) moves past each event once its
  command is submitted - under the client id \"cross-context-route\" and
  the idempotency key `skilj-cross-context-route:<route>:<sequence>`, so a
  crash between submission and cursor runs it once. A failing submission
  blocks the route and is retried with backoff, then parked (kind
  `cross_context_route`) and passed over. `:start-from` (`:beginning`, the
  default, `:latest`, a sequence or an Instant) seeds a new cursor."
  (:require [skilj.blobs :as blobs]
            [clojure.tools.logging :as log]
            [next.jdbc :as jdbc]
            [skilj.db :as db]
            [skilj.events :as events]
            [skilj.ids :as ids]
            [skilj.json :as json])
  (:import (java.time Duration Instant OffsetDateTime ZoneOffset)))

(defn- odt ^OffsetDateTime [^Instant i] (when i (OffsetDateTime/ofInstant i ZoneOffset/UTC)))

(defn- cursor-row [ds context route]
  (db/query-one ds [(str "SELECT last_dispatched_sequence, retry_attempt_count, retry_first_failed_at,"
                         " retry_next_attempt_at FROM " (db/schema-ident context)
                         ".cross_context_route_cursors WHERE route_name = ?") route]))

(defn- advance! [ds context route sequence]
  (db/execute! ds [(str "INSERT INTO " (db/schema-ident context) ".cross_context_route_cursors (route_name,"
                        " last_dispatched_sequence, updated_at) VALUES (?, ?, ?) ON CONFLICT (route_name) DO UPDATE SET"
                        " last_dispatched_sequence = EXCLUDED.last_dispatched_sequence, updated_at = EXCLUDED.updated_at,"
                        " retry_attempt_count = 0, retry_first_failed_at = NULL, retry_next_attempt_at = NULL")
                   route sequence (ids/now)]))

(defn- retry-later! [ds context route cursor attempt first-failed next-at]
  (db/execute! ds [(str "INSERT INTO " (db/schema-ident context) ".cross_context_route_cursors (route_name,"
                        " last_dispatched_sequence, updated_at, retry_attempt_count, retry_first_failed_at,"
                        " retry_next_attempt_at) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (route_name) DO UPDATE SET"
                        " retry_attempt_count = EXCLUDED.retry_attempt_count,"
                        " retry_first_failed_at = EXCLUDED.retry_first_failed_at,"
                        " retry_next_attempt_at = EXCLUDED.retry_next_attempt_at")
                   route cursor (ids/now) attempt (odt first-failed) (odt next-at)]))

(defn- defer! [ds context route cursor ^Instant next-at]
  (db/execute! ds [(str "INSERT INTO " (db/schema-ident context) ".cross_context_route_cursors (route_name,"
                        " last_dispatched_sequence, updated_at, retry_next_attempt_at) VALUES (?, ?, ?, ?)"
                        " ON CONFLICT (route_name) DO UPDATE SET retry_next_attempt_at = EXCLUDED.retry_next_attempt_at")
                   route cursor (ids/now) (odt next-at)]))

(defn- highest-of-type [ds context type-name ^Instant at-or-before]
  (or (:m (db/query-one ds [(str "SELECT MAX(sequence) AS m FROM " (db/schema-ident context) ".events"
                                 " WHERE event_type_name = ? AND (?::timestamptz IS NULL OR metadata_created_at <= ?)")
                            type-name (odt at-or-before) (odt at-or-before)]))
      -1))

(defn idempotency-key
  "skilj's `cross_context_route_idempotency_key`."
  [route sequence]
  (str "skilj-cross-context-route:" route ":" sequence))

(defn- park! [ds {:keys [name target-context command-type]} sequence payload-json message attempt ^Instant first-failed ^Instant now]
  (let [t (db/schema-ident target-context)
        request (or (try (json/read-str payload-json) (catch Exception _ nil)) payload-json)]
    (blobs/park-holding!
     ds target-context (blobs/type-fields ds target-context "command_types" command-type) request (odt now)
     (fn [tx]
    (:id (db/query-one tx [(str "INSERT INTO " t ".parked_deliveries (id, source, kind, identifier, access_token_id,"
                          " target_bounded_context, target_command_type, request_json, error, attempt_count,"
                          " first_failed_at, last_failed_at, tags) SELECT ?, ?, 'cross_context_route', ?, NULL, ?, ?, ?::jsonb, ?, ?, ?, ?,"
                          " COALESCE((SELECT " t ".extract_plain_tags(ct.tag_mappings, ?::jsonb::text) FROM " t
                          ".command_types ct WHERE ct.name = ?), '[]'::jsonb)"
                          " ON CONFLICT (source, kind, identifier, (COALESCE(access_token_id, ''))) DO UPDATE SET"
                          " target_bounded_context = EXCLUDED.target_bounded_context,"
                          " target_command_type = EXCLUDED.target_command_type, request_json = EXCLUDED.request_json,"
                          " error = EXCLUDED.error, attempt_count = EXCLUDED.attempt_count,"
                          " last_failed_at = EXCLUDED.last_failed_at, tags = EXCLUDED.tags RETURNING id")
                     (ids/token-id) (str "cross-context-route:" name) (str sequence) target-context command-type
                     (json/write-str request) message attempt (odt first-failed) (odt now)
                     (json/write-str request) command-type]))))))

(defn catch-up!
  "Runs the route declared in `context` over the events it hasn't routed
  yet, under skilj's advisory lock for it. `submit` is `(fn [payload-json
  opts] outcome)`, or returns nil when this engine doesn't declare the
  target command type (the route waits for an instance that does). `retry`
  as `skilj.deadlines/default-retry`."
  [ds context {:keys [name on route start-from target-context command-type] :as r} submit retry]
  (jdbc/with-transaction [lock ds]
    (db/query-one lock ["SELECT pg_advisory_xact_lock(hashtext(?)::bigint) AS l" (str "cross_context_route:" context ":" name)])
    (let [row (cursor-row ds context name)]
      (if (and (nil? row) (not (contains? #{nil :beginning} start-from)))
        (advance! ds context name (cond (= :latest start-from) (highest-of-type ds context on nil)
                                        (integer? start-from) start-from
                                        (instance? Instant start-from) (highest-of-type ds context on start-from)))
        (let [cursor (or (:last_dispatched_sequence row) -1)
              next-at (some-> (:retry_next_attempt_at row) db/->instant)]
          (when-not (and next-at (.isBefore (Instant/now) next-at))
            (loop [[e & more] (events/read-events ds context {:after cursor :limit 1000 :types [on]})
                   attempt (or (:retry_attempt_count row) 0)
                   first-failed (some-> (:retry_first_failed_at row) db/->instant)
                   cursor cursor]
              (when e
                (let [payload (try (route (:payload e))
                                   (catch Exception ex
                                     (log/warnf ex "skilj: cross-context route %s failed on event %d - skipping" name (:sequence e))
                                     nil))]
                  (cond
                    (nil? payload)
                    (do (advance! ds context name (:sequence e)) (recur more 0 nil (:sequence e)))

                    (not (db/query-one ds [(str "SELECT 1 FROM " (db/schema-ident target-context) ".command_types WHERE name = ?")
                                           command-type]))
                    (do (log/warnf "skilj: cross-context route %s's target command type %s/%s isn't registered - skipping event %d"
                                   name target-context command-type (:sequence e))
                        (advance! ds context name (:sequence e))
                        (recur more 0 nil (:sequence e)))

                    :else
                    (let [payload-json (json/write-str payload)
                          result (try {:outcome (submit payload-json
                                                        {:client-id "cross-context-route"
                                                         :correlation-id (get-in e [:metadata :correlation-id])
                                                         :causation-id (str context ":" (:sequence e))
                                                         :idempotency-key (idempotency-key name (:sequence e))})}
                                      (catch Exception ex {:error ex}))]
                      (cond
                        (and (contains? result :outcome) (nil? (:outcome result)))
                        (do (log/warnf "skilj: cross-context route %s: this instance can't submit %s/%s - retrying later"
                                       name target-context command-type)
                            (defer! ds context name cursor (.plusSeconds (Instant/now) 10)))

                        (:error result)
                        (let [attempt (inc attempt)
                              now (Instant/now)
                              first-failed (or first-failed now)
                              elapsed (.toMillis (Duration/between ^Instant first-failed now))
                              message (or (.getMessage ^Exception (:error result)) (str (:error result)))
                              {:keys [initial-ms multiplier max-ms max-attempts max-elapsed-ms]} retry]
                          (if (or (and max-attempts (>= attempt max-attempts)) (and max-elapsed-ms (>= elapsed max-elapsed-ms)))
                            (do (log/errorf "skilj: cross-context route %s: event %d's command failed %d times - parking it: %s"
                                            name (:sequence e) attempt message)
                                (park! ds r (:sequence e) payload-json message attempt first-failed now)
                                (advance! ds context name (:sequence e))
                                (recur more 0 nil (:sequence e)))
                            (do (log/warnf "skilj: cross-context route %s: event %d's command failed (attempt %d) - will retry: %s"
                                           name (:sequence e) attempt message)
                                (retry-later! ds context name cursor attempt first-failed
                                              (.plusMillis now (long (min max-ms (* initial-ms (Math/pow multiplier (dec attempt))))))))))

                        :else
                        (do (when (= :deduplicated (:outcome (:outcome result)))
                              (log/warnf "skilj: cross-context route %s's idempotency key for event %d was already present" name (:sequence e)))
                            (advance! ds context name (:sequence e))
                            (recur more 0 nil (:sequence e)))))))))))))))
