(ns skilj.reads
  "Reading events with an event read token - skilj's FetchEvents,
  ConsumeEvents, AcknowledgeEvents and SearchUsedTags, the reads behind the
  REST surface's `GET /v1/events`, `/v1/events/consume`,
  `/v1/events/consume/ack` and `/v1/events/tags`.

  A token reads one event type, which must allow reads
  (`:event-read-allowed`), and a token with a scope only the events of its
  owner. Private fields are always null in what it reads; sensitive fields
  are served as stored.

  Positions are checked against the database epoch - the Postgres system
  identifier and timeline, as skilj computes it - so a position read before
  a failover or restore is refused rather than silently skipping events.

  Server-side read cursors are skilj's `read_cursors` rows, locked with
  skilj's advisory lock, so Rust and Clojure instances share them."
  (:require [clojure.string :as str]
            [next.jdbc :as jdbc]
            [skilj.db :as db]
            [skilj.events :as events]
            [skilj.filters :as filters]
            [skilj.ids :as ids]
            [skilj.json :as json])
  (:import (java.time Duration Instant OffsetDateTime ZoneOffset)))

(def default-max-events-per-read
  "skilj's `config.max_events_per_read`."
  1000)

(def default-checkout-lease
  "skilj's `config.read_cursor_checkout_lease`."
  (Duration/ofMinutes 5))

(defn- fail [error msg & [data]]
  (throw (ex-info msg (assoc data :skilj/error error))))

;; --- epochs --------------------------------------------------------------------

(def ^:private epoch-sql
  "skilj's `EPOCH_SQL`."
  (str "coalesce(nullif(current_setting('skilj.system_identifier', true), ''), "
       "set_config('skilj.system_identifier', "
       "(SELECT system_identifier::text FROM pg_control_system()), false)) "
       "|| '-' || substr(pg_walfile_name(pg_current_wal_lsn()), 1, 8)"))

(defn current-epoch [connectable]
  (:epoch (db/query-one connectable [(str "SELECT " epoch-sql " AS epoch")])))

(defn require-epoch!
  "Throws `:epoch-changed` when a position supplied with `supplied` was read
  in another epoch than `current`."
  [supplied current]
  (when (and supplied (not= supplied current))
    (fail :epoch-changed (str "this position was read in database epoch " supplied
                              ", but the database is now in epoch " current)
          {:supplied supplied :current current})))

;; --- the token's event type ------------------------------------------------------

(defn read-type
  "The event type the event read token reads, checked as skilj's
  `check_fetch_events` checks it: reads allowed and the filters valid."
  [connectable {:keys [bounded-context event-type]} filters]
  (let [row (db/query-one connectable
                          [(str "SELECT name, schema, schema_version, owner_tag_key, event_read_allowed,"
                                " private_fields::text AS private_fields"
                                " FROM " (db/schema-ident bounded-context) ".event_types WHERE name = ?")
                           event-type])]
    (when-not (:event_read_allowed row)
      (fail :event-read-not-allowed (str "event type " event-type " doesn't allow reads")))
    (when-not (filters/valid? (:schema row) filters)
      (fail :invalid-filter "a filter is invalid"))
    row))

(defn- null-field
  "`payload` with the leaf at `field` (a top-level name or a two-segment
  dotted path) set to null, when it is there."
  [payload field]
  (let [[outer inner] (str/split field #"\." 2)]
    (cond
      (nil? inner) (if (contains? payload outer) (assoc payload outer nil) payload)
      (and (map? (get payload outer)) (contains? (get payload outer) inner)) (assoc-in payload [outer inner] nil)
      :else payload)))

(defn- redact-private-fields
  "The event with every private field of its type null - skilj's
  `redact_private_fields`."
  [row-type event]
  (let [fields (keep #(get % "field") (or (json/read-str (:private_fields row-type)) []))]
    (if (empty? fields)
      event
      (let [text (json/write-str (reduce null-field (json/read-str (:payload-json event)) fields))]
        (assoc event :payload-json text :payload (json/read-keywordized text))))))

;; --- paging ----------------------------------------------------------------------

(defn- page
  "skilj's `collect_authorized_event_page`: the token's events after `after`
  (up to `up-to`), of its owner, with `correlation-id`, matching `filters`,
  at most `max`, walked in chunks. `:scanned-through` is the last event
  examined: the newest in range when the walk reached the end."
  [ds {:keys [bounded-context scope]} row-type {:keys [after up-to correlation-id filters max]}]
  (let [s (db/schema-ident bounded-context)
        type-name (:name row-type)
        owner (:owner_tag_key row-type)
        head (:m (db/query-one ds [(str "SELECT max(sequence) AS m FROM " s ".events WHERE sequence > ?"
                                        " AND (?::bigint IS NULL OR sequence <= ?) AND event_type_name = ?")
                                   after up-to up-to type-name]))]
    (if (nil? head)
      {:events [] :scanned-through nil}
      (loop [after after acc []]
        (let [remaining (- max (count acc))
              rows (db/query ds (cond-> [(str "SELECT sequence, event_type_name, payload, metadata_type,"
                                              " metadata_version, metadata_client_id, metadata_created_at,"
                                              " metadata_correlation_id, metadata_causation_id, tags::text AS tags,"
                                              " origin_kind, origin_source_content, origin_source_context,"
                                              " origin_command_id FROM " s ".events"
                                              " WHERE sequence > ? AND sequence <= ? AND event_type_name = ?"
                                              (when correlation-id " AND metadata_correlation_id = ?")
                                              (when (and scope owner)
                                                (str " AND sequence IN (SELECT r.sequence FROM " s ".event_tag_refs r"
                                                     " WHERE r.tag_id = " s ".event_tag_id(?::text, ?::text)"
                                                     " AND r.event_type_name = ?)"))
                                              " ORDER BY sequence LIMIT ?")
                                         after head type-name]
                                  correlation-id (conj correlation-id)
                                  (and scope owner) (conj owner scope type-name)
                                  true (conj remaining)))
              chosen (->> rows
                          (map #(events/row->event bounded-context %))
                          (filter #(filters/matches? (:payload-json %) filters))
                          (take remaining))
              acc (into acc chosen)
              short? (< (count rows) remaining)]
          (cond
            short? {:events acc :scanned-through head}
            (>= (count acc) max) {:events acc :scanned-through (:sequence (peek (vec rows)))}
            :else (recur (:sequence (peek (vec rows))) acc)))))))

;; --- FetchEvents -------------------------------------------------------------------

(defn fetch
  "skilj's FetchEvents for the event read `token` (as `skilj.tokens`
  returns it). `opts`: `:filters`, `:after` (a sequence), `:cursor-epoch`
  (the epoch an `after` cursor names), `:epoch`, `:up-to`,
  `:correlation-id`, `:max` (default 1000). Returns `{:events .. :next-cursor
  .. :epoch .. :event-type row}`; `:next-cursor` is \"<sequence>@<epoch>\"."
  [ds token {:keys [filters after cursor-epoch epoch up-to correlation-id max check-after]
             :or {max default-max-events-per-read}}]
  (let [row-type (read-type ds token filters)
        s (db/schema-ident (:bounded-context token))
        {latest :latest current :epoch} (db/query-one ds [(str "SELECT (SELECT MAX(sequence) FROM " s
                                                               ".events) AS latest, " epoch-sql " AS epoch")])]
    (require-epoch! epoch current)
    (require-epoch! cursor-epoch current)
    (when (and after (> after (or latest -1)))
      (fail :after-past-latest (str "after " after " is past the latest committed sequence " (or latest -1))
            {:after after :latest (or latest -1)}))
    (when check-after (check-after))
    (let [{matched :events scanned :scanned-through}
          (page ds token row-type {:after (or after -1) :up-to up-to :correlation-id correlation-id
                                   :filters filters :max max})
          last-served (:sequence (peek matched))
          next-position (if (< (count matched) max)
                          (some->> [last-served scanned] (remove nil?) seq (apply clojure.core/max))
                          last-served)
          next-cursor (some-> (or next-position after) (str "@" current))]
      (require-epoch! current (current-epoch ds))
      {:events (mapv #(redact-private-fields row-type %) matched)
       :next-cursor next-cursor
       :epoch current
       :event-type row-type})))

;; --- ConsumeEvents and AcknowledgeEvents -------------------------------------------

(defn- lock-cursor! [tx {:keys [bounded-context id]}]
  (db/query-one tx ["SELECT pg_advisory_xact_lock(hashtext(?)::bigint) AS l"
                    (str "read_cursor:" bounded-context ":" id)]))

(defn- cursor [connectable {:keys [bounded-context id]}]
  (some-> (db/query-one connectable [(str "SELECT ack_mode, sequence, updated_at, checked_out_at FROM "
                                          (db/schema-ident bounded-context) ".read_cursors WHERE token_id = ?")
                                     id])
          (update :ack_mode {"auto_advance" :auto-advance "manual_ack" :manual-ack})
          (update :checked_out_at #(some-> % db/->instant))))

(defn- check-start! [{:keys [start-from start-at-sequence start-at-time]}]
  (case start-from
    :at-sequence (when (or (nil? start-at-sequence) start-at-time)
                   (fail :start-at-sequence-mismatch "start_at_sequence mismatch"))
    :at-time (when (or (nil? start-at-time) start-at-sequence)
               (fail :start-at-time-mismatch "start_at_time mismatch"))
    (when (or start-at-sequence start-at-time)
      (fail :start-at-value-not-allowed "start value not allowed"))))

(defn- initial-position
  "Where a token's first consume starts - skilj's `try_initial_consume_position`."
  [ds {:keys [bounded-context scope start-from start-at-sequence start-at-time] :as token} row-type]
  (check-start! token)
  (case start-from
    :beginning -1
    :at-sequence start-at-sequence
    (let [s (db/schema-ident bounded-context)
          owner (:owner_tag_key row-type)]
      (or (:m (db/query-one ds (cond-> [(str "SELECT max(sequence) AS m FROM " s ".events"
                                             " WHERE event_type_name = ?"
                                             (when (= :at-time start-from) " AND metadata_created_at <= ?")
                                             (when (and scope owner)
                                               (str " AND sequence IN (SELECT r.sequence FROM " s ".event_tag_refs r"
                                                    " WHERE r.tag_id = " s ".event_tag_id(?::text, ?::text)"
                                                    " AND r.event_type_name = ?)")))
                                        (:name row-type)]
                                 (= :at-time start-from) (conj (OffsetDateTime/ofInstant ^Instant start-at-time
                                                                                         ZoneOffset/UTC))
                                 (and scope owner) (conj owner scope (:name row-type)))))
          -1))))

(defn consume
  "skilj's ConsumeEvents: the next events after the token's server-side
  cursor. `opts`: `:mode` (`:auto-advance` or `:manual-ack`; required on the
  first call, after that it may only restate the cursor's), `:filters`,
  `:max`, `:lease` (a Duration). Returns `{:events .. :epoch ..
  :event-type row}`."
  [ds token {:keys [mode filters max lease]
             :or {max default-max-events-per-read lease default-checkout-lease}}]
  (let [row-type (read-type ds token filters)
        epoch (current-epoch ds)
        existing (cursor ds token)]
    (when-not existing (check-start! token))
    (when (or (and (nil? existing) (nil? mode))
              (and existing mode (not= mode (:ack_mode existing))))
      (fail :cursor-ack-mode-mismatch "the ack mode doesn't match the cursor's"))
    (loop [expected (:sequence existing)]
      (let [position (if (some? expected) expected (initial-position ds token row-type))
            {candidates :events scanned :scanned-through}
            (page ds token row-type {:after position :filters filters :max max})
            result
            (jdbc/with-transaction [tx ds]
              (lock-cursor! tx token)
              (require-epoch! epoch (current-epoch tx))
              (let [existing (cursor tx token)
                    current (:sequence existing)]
                (if (not= current expected)
                  {::retry current}
                  (let [new? (nil? existing)
                        mode (or mode (:ack_mode existing))
                        position (if existing (:sequence existing) position)
                        now (Instant/now)
                        leased? (and (= :manual-ack mode) (not new?)
                                     (some-> ^Instant (:checked_out_at existing) (.plus ^Duration lease) (.isAfter now)))
                        served (if leased? [] (vec (take max (filter #(> (:sequence %) position) candidates))))
                        highest (some-> (peek served) :sequence)
                        caught-up (when (< (count served) max)
                                    (clojure.core/max position (or highest position) (or scanned position)))
                        next-position (case mode
                                        :auto-advance (or caught-up highest position)
                                        :manual-ack (if (and (not leased?) (empty? served))
                                                      (or caught-up position)
                                                      position))
                        s (db/schema-ident (:bounded-context token))
                        stamp (OffsetDateTime/ofInstant now ZoneOffset/UTC)]
                    (cond
                      new?
                      (db/execute! tx [(str "INSERT INTO " s ".read_cursors (token_id, ack_mode, sequence,"
                                            " updated_at, checked_out_at) VALUES (?, ?, ?, ?, ?)"
                                            " ON CONFLICT (token_id) DO UPDATE SET ack_mode = EXCLUDED.ack_mode,"
                                            " sequence = EXCLUDED.sequence, updated_at = EXCLUDED.updated_at,"
                                            " checked_out_at = EXCLUDED.checked_out_at")
                                       (:id token) ({:auto-advance "auto_advance" :manual-ack "manual_ack"} mode)
                                       next-position stamp
                                       (when (and (= :manual-ack mode) (seq served)) stamp)])
                      (or (= :auto-advance mode)
                          (and (not leased?) (empty? served) (not= next-position position)))
                      (db/execute! tx [(str "UPDATE " s ".read_cursors SET sequence = ?, updated_at = ?"
                                            " WHERE token_id = ?") next-position stamp (:id token)])
                      (and (not leased?) (seq served))
                      (db/execute! tx [(str "UPDATE " s ".read_cursors SET checked_out_at = ? WHERE token_id = ?")
                                       stamp (:id token)]))
                    {:served served}))))]
        (if (contains? result ::retry)
          (recur (::retry result))
          {:events (mapv #(redact-private-fields row-type %) (:served result))
           :epoch epoch
           :event-type row-type})))))

(defn acknowledge
  "skilj's AcknowledgeEvents: moves the token's manual-ack cursor to
  `sequence` and releases its claim. `epoch`, when given, must be the
  current one."
  [ds token sequence epoch]
  (jdbc/with-transaction [tx ds]
    (lock-cursor! tx token)
    (require-epoch! epoch (current-epoch tx))
    (let [c (cursor tx token)]
      (cond
        (nil? c) (fail :no-read-cursor "this token has no read cursor yet")
        (not= :manual-ack (:ack_mode c)) (fail :not-manual-ack-cursor "this read cursor isn't manual-ack")
        (< sequence (:sequence c)) (fail :acknowledgement-regresses "an acknowledgement can't move the cursor back"))
      (db/execute! tx [(str "UPDATE " (db/schema-ident (:bounded-context token)) ".read_cursors"
                            " SET sequence = ?, updated_at = ?, checked_out_at = NULL WHERE token_id = ?")
                       sequence (ids/now) (:id token)])
      nil)))

;; --- SearchUsedTags ------------------------------------------------------------------

(defn- prefix-upper
  "The least string above every string starting with `prefix` - skilj's
  `prefix_upper` - or nil when there is none."
  [^String prefix]
  (loop [cps (vec (.toArray (.codePoints prefix)))]
    (when (seq cps)
      (let [last-cp (peek cps)
            next (if (= last-cp 0xd7ff) 0xe000 (inc last-cp))]
        (if (<= next 0x10ffff)
          (let [sb (StringBuilder.)]
            (doseq [cp (pop cps)] (.appendCodePoint sb (int cp)))
            (.appendCodePoint sb (int next))
            (str sb))
          (recur (pop cps)))))))

(defn search-used-tags
  "skilj's SearchUsedTags for an event read token: the values of tag `key`
  starting with `prefix` that events of the token's type (of its owner)
  carry, in order, at most `limit`."
  [ds {:keys [bounded-context event-type scope]} key prefix limit]
  (if (zero? limit)
    []
    (let [s (db/schema-ident bounded-context)
          upper (prefix-upper prefix)
          joins (when scope (str "JOIN " s ".events e ON e.sequence = r.sequence"
                                 " JOIN " s ".event_types et ON et.name = r.event_type_name"))
          owner-filter (if scope
                         (str "AND (et.owner_tag_key IS NULL OR e.tags @> "
                              "jsonb_build_array(jsonb_build_object('key', et.owner_tag_key, 'value', ?::text)))")
                         "AND ?::text IS NULL")
          used (str "EXISTS (SELECT 1 FROM " s ".event_tag_refs r " joins
                    " WHERE r.tag_id = d.id "
                    (if event-type "AND r.event_type_name = ? " "AND ?::text IS NULL ")
                    owner-filter " OFFSET 0)")
          range (if upper "d.tag_value >= ? AND d.tag_value < ?" "?::text IS NULL AND d.tag_value >= ?")
          used-params [event-type scope]
          sql (str "SELECT tag_value FROM ("
                   "(SELECT d.tag_value FROM " s ".event_tag_values d"
                   " WHERE d.tag_key = ? AND " range " AND " used " ORDER BY d.tag_value LIMIT ?)"
                   " UNION ALL "
                   "(SELECT d.tag_value FROM " s ".event_tag_values d"
                   " WHERE d.tag_key = ? AND d.tag_value IS NULL AND ? = '' AND " used " LIMIT ?)"
                   ") suggestions ORDER BY tag_value NULLS FIRST LIMIT ?")
          lim (clojure.core/min limit 100)
          params (concat [key] (if upper [prefix upper] [nil prefix]) used-params [lim]
                         [key prefix] used-params [lim] [lim])]
      (mapv (fn [r] {:key key :value (:tag_value r)}) (db/query ds (into [sql] params))))))
