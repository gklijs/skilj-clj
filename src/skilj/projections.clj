(ns skilj.projections
  "Projections, stored as skilj stores them: one `projection_state` row per
  instance (`key`), its state as JSON, `as_of_sequence` the last event folded
  into it, and the projection's `caught_up_to` in `projections`.

  A projection definition:

    {:name \"AccountBalance\"
     :sync true                       ; folded in the writing transaction
     :schema {...}                    ; JSON Schema of the state
     :consumes #{\"MoneyDeposited\" \"MoneyWithdrawn\"}
     :initial {:balance 0}            ; the state of an instance before any event
     :keys (fn [event] [(-> event :payload :account_id)])  ; default: [\"\"]
     :project (fn [state event] new-state)
     :owner-tag-key nil
     :requires-capability nil         ; see below
     :subject-key nil                 ; see below
     :partition-count 1               ; see below
     :live-fold-compatible false}     ; see below

  The same projection declared by a Rust and a Clojure instance must fold
  the same way: both write the rows, and either may fold a given event.

  Readers. With `:requires-capability \"staff\"` only a grant holding that
  capability reads the projection over GraphQL; for any other it doesn't
  exist. It is registered, so instances that don't declare the projection
  enforce it too, and changing it applies at once, without a rebuild.

  Sensitive state. Folds see stored ciphertext, and the state keeps it.
  With `:subject-key \"customer\"`, the instance key is the value of that
  subject, and a GraphQL reader entitled to it reads the state decrypted
  under that subject's data key. Without it the state stays encrypted for
  every reader. It isn't registered, so changing it needs no rebuild.

  Rebuilds. A changed definition that can't be applied to what was already
  folded is staged as a pending rebuild (`projection_rebuilds`), and only
  replayed when asked for (`rebuild!`): the rebuild folds the whole stream
  into `projection_rebuild_state` and, once it reaches the latest sequence,
  is promoted to be the live projection. While a rebuild is staged or
  building, or while this instance declares a different schema than the
  live one, the live fold pauses: an async projection stops catching up, and
  a write to a context with a paused sync projection is refused
  (`:live-fold-paused`). `:live-fold-compatible true` lifts the pause: the
  developer asserts the deployed fold preserves the live schema and its
  meaning.

  Partitions. An async projection with a `:partition-count` above 1 is
  caught up per partition, so several instances can share the work: each
  instance key goes to partition `fnv1a64(key) mod count`, and per tick an
  instance folds the partitions whose advisory lock it wins, tracking each
  one in `projection_partition_progress`. The projection's `caught_up_to` is
  the lowest partition's. This is skilj's `PARTITION_COUNT`, with the same
  hash and lock keys, so Rust and Clojure instances share partitions. Like
  skilj, it isn't registered: it only divides work, so changing it needs no
  rebuild. Sync projections and rebuilds ignore it."
  (:require [clojure.tools.logging :as log]
            [next.jdbc :as jdbc]
            [skilj.db :as db]
            [skilj.events :as events]
            [skilj.json :as json]
            [skilj.schema :as schema]))

(defn instance-keys
  "The instances `event` folds into: none for a type the projection doesn't
  consume."
  [{:keys [consumes keys]} event]
  (if (contains? (set consumes) (:event-type event))
    (vec (distinct (map str (if keys (keys event) [""]))))
    []))

(defn- owner-of [{:keys [owner-tag-key]} event]
  (when owner-tag-key
    (some #(when (= owner-tag-key (:key %)) (:value %)) (:tags event))))

(defn- rebuild-staged? [tx context name]
  (:e (db/query-one tx [(str "SELECT EXISTS (SELECT 1 FROM " (db/schema-ident context)
                             ".projection_rebuilds WHERE projection_name = ?) AS e") name])))

(defn lock-projection!
  "Locks a projection's row; nil when it isn't registered. The row has
  `:paused` set when the live fold may not run: `declared` (this instance's
  definition, nil if it declares none) doesn't say `:live-fold-compatible`,
  and either declares a schema other than the live one or a rebuild is
  staged or building - skilj's `lock_projection_and_check_paused`. The
  rebuild check runs as its own statement after the lock, so a rebuild
  staged while this waited is seen. With `share?` the row is locked FOR
  SHARE, as a partition's catch-up does, so partitions fold concurrently."
  ([tx context name declared] (lock-projection! tx context name declared false))
  ([tx context name declared share?]
   (when-let [row (db/query-one tx [(str "SELECT caught_up_to, sync, schema FROM " (db/schema-ident context)
                                         ".projections WHERE name = ? "
                                         (if share? "FOR SHARE" "FOR NO KEY UPDATE")) name])]
     (assoc row :paused
            (cond
              (:live-fold-compatible declared) false
              (and declared (not= (schema/schema-text (:schema declared)) (:schema row))) true
              :else (boolean (rebuild-staged? tx context name)))))))

(defn- paused! [name]
  (throw (ex-info (str "projection " name " has a rebuild staged or building, or this instance"
                       " declares a different schema than the live one; its live fold is paused")
                  {:skilj/error :live-fold-paused :projection name})))

(defn fold-event!
  "Folds `event` (already inserted on `tx`) into the projection's instances,
  skipping an instance that already holds it. With `rebuild?`, into the
  building rebuild's instances (`projection_rebuild_state`) instead. With
  `keep-key?`, only into the instances whose key it accepts."
  ([tx context projection event] (fold-event! tx context projection event false))
  ([tx context projection event rebuild?] (fold-event! tx context projection event rebuild? nil))
  ([tx context projection event rebuild? keep-key?]
   (let [schema (db/schema-ident context)
         table (str schema (if rebuild? ".projection_rebuild_state" ".projection_state"))
         status (when rebuild? " AND status = 'building'")
         ks (sort (cond->> (instance-keys projection event) keep-key? (filter keep-key?)))]
     (when (seq ks)
       ;; SELECT .. FOR NO KEY UPDATE can't lock a row that doesn't exist yet,
       ;; so absent instances are inserted first: a concurrent first writer
       ;; then waits on this one's row and folds on top of it, as skilj's
       ;; lock_projection_states makes it.
       (db/execute! tx [(str "INSERT INTO " table " (projection_name, " (when rebuild? "status, ")
                             "key, state, as_of_sequence, updated_at)"
                             " SELECT ?, " (when rebuild? "'building', ") "u.key, ?, -1, now()"
                             " FROM unnest(?::text[]) AS u(key)"
                             " ON CONFLICT (projection_name, " (when rebuild? "status, ") "key) DO NOTHING")
                        (:name projection) (json/write-str (:initial projection)) (into-array String ks)])
       (let [stored (into {} (map (juxt :key identity))
                          (db/query tx [(str "SELECT key, as_of_sequence, state FROM " table
                                             " WHERE projection_name = ?" status " AND key = ANY(?::text[])"
                                             " ORDER BY key FOR NO KEY UPDATE")
                                        (:name projection) (into-array String ks)]))
             owner (owner-of projection event)
             folded (for [k ks
                          :let [{:keys [as_of_sequence state]} (get stored k)]
                          :when (< (or as_of_sequence -1) (:sequence event))]
                      {:key k
                       :state (json/write-str
                               ((:project projection)
                                ;; At -1 the row is the placeholder inserted above.
                                (if (and state (<= 0 as_of_sequence))
                                  (json/read-keywordized state)
                                  (:initial projection))
                                event))})]
         (when (seq folded)
           (db/execute! tx [(str "INSERT INTO " table " (projection_name, "
                                 (when rebuild? "status, ")
                                 "key, state, owner, as_of_sequence, updated_at)"
                                 " SELECT ?, " (when rebuild? "'building', ")
                                 "u.key, u.state, u.owner, ?, now()"
                                 " FROM unnest(?::text[], ?::text[], ?::text[]) AS u(key, state, owner)"
                                 " ON CONFLICT (projection_name, " (when rebuild? "status, ") "key) DO UPDATE SET"
                                 " state = EXCLUDED.state,"
                                 " owner = COALESCE(EXCLUDED.owner, " table ".owner),"
                                 " as_of_sequence = EXCLUDED.as_of_sequence, updated_at = now()"
                                 " WHERE " table ".as_of_sequence < EXCLUDED.as_of_sequence")
                            (:name projection) (:sequence event)
                            (into-array String (map :key folded))
                            (into-array String (map :state folded))
                            (into-array String (repeat (count folded) owner))])))))))

(defn set-caught-up! [tx context name sequence]
  (db/execute! tx [(str "UPDATE " (db/schema-ident context)
                        ".projections SET caught_up_to = ? WHERE name = ?") sequence name]))

(defn sync-projection-names [tx context]
  (mapv :name (db/query tx [(str "SELECT name FROM " (db/schema-ident context)
                                 ".projections WHERE sync ORDER BY name")])))

(defn fold-into-sync-projections!
  "skilj's rule for every event written: each sync projection registered in
  the context is folded in the same transaction. One this instance doesn't
  declare is refused if it consumes the event - committed, it would miss the
  event for good - and otherwise only has its `caught_up_to` advanced."
  [tx context declared sync-names event]
  (doseq [name sync-names]
    (when-let [row (lock-projection! tx context name (get declared name))]
      (when (:paused row) (paused! name))
      (if-let [projection (get declared name)]
        (fold-event! tx context projection event)
        (when (:e (db/query-one tx [(str "SELECT EXISTS (SELECT 1 FROM " (db/schema-ident context)
                                         ".projection_consumed_event_types"
                                         " WHERE projection_name = ? AND event_type_name = ?) AS e")
                                    name (:event-type event)]))
          (throw (ex-info (str "sync projection " name " consumes " (:event-type event)
                               " but isn't declared by this instance, so it can't be folded here")
                          {:skilj/error :sync-projection-not-declared :projection name
                           :event-type (:event-type event)}))))
      (set-caught-up! tx context name (:sequence event)))))

(defn fold-history!
  "Folds every event of the projection's types after `after` (up to
  `up-to`), in chunks, returning the last sequence seen."
  [tx context projection after up-to]
  (loop [after after]
    (let [chunk (filter #(<= (:sequence %) up-to)
                        (events/read-events tx context {:after after :limit 500
                                                        :types (vec (:consumes projection))}))]
      (doseq [e chunk] (fold-event! tx context projection e))
      (if (= 500 (count chunk))
        (recur (:sequence (last chunk)))
        after))))

(defn partition-count
  "The projection's partition count, at least 1."
  [projection]
  (max 1 (long (or (:partition-count projection) 1))))

(defn partition-for-key
  "The partition of instance `key`: 64-bit FNV-1a over its UTF-8 bytes,
  unsigned, mod `partition-count` - skilj's `partition_for_key`, which every
  instance, Rust or Clojure, must agree on."
  [^String key partition-count]
  (let [hash (reduce (fn [h b] (unchecked-multiply (bit-xor h (bit-and (long b) 0xff)) 0x100000001b3))
                     (unchecked-long 0xcbf29ce484222325)
                     (.getBytes key java.nio.charset.StandardCharsets/UTF_8))]
    (Long/remainderUnsigned hash (long partition-count))))

(defn partition-lock-key
  "The advisory lock key (through `hashtext`) a partition's catch-up races
  for: skilj's `partition_lock_key`, so Rust and Clojure instances exclude
  each other."
  [context projection-name partition-index]
  (str "projection_partition:" context ":" projection-name ":" partition-index))

(def ^:private max-events-per-partition-tick
  "Each partition folds a batch in one transaction, so a failing event rolls
  back the partition's whole batch: this bounds it, as skilj's
  `MAX_EVENTS_PER_PARTITION_TICK` does."
  1000)

(defn- partition-progress
  "`{partition-index [caught-up-to partition-count]}`: the count is the one
  the writing instance used, nil on a row written before skilj recorded it."
  [ds context name]
  (into {} (map (juxt :partition_index (juxt :caught_up_to :partition_count)))
        (db/query ds [(str "SELECT partition_index, caught_up_to, partition_count FROM "
                           (db/schema-ident context)
                           ".projection_partition_progress WHERE projection_name = ?") name])))

(defn- seed-partitions! [ds s name n parent]
  (db/execute! ds [(str "INSERT INTO " s ".projection_partition_progress"
                        " (projection_name, partition_index, caught_up_to, partition_count, updated_at)"
                        " SELECT ?, gs, ?, ?, now() FROM generate_series(0, ?::int - 1) AS gs"
                        " ON CONFLICT (projection_name, partition_index) DO NOTHING")
                   name parent n n]))

(defn- catch-up-partitioned!
  "One tick of skilj's `catch_up_partitioned_projection`. Missing progress
  rows are seeded at the projection's `caught_up_to`, so raising the count
  replays nothing. One batch of events is read; each partition behind it
  that this instance wins the advisory lock for folds the batch's instances
  in its partition, and records its progress, in one transaction. The lock
  only saves work: `as_of_sequence` already keeps an event from being folded
  twice. Then the projection's `caught_up_to` is raised, never lowered, to
  the lowest partition's progress. Returns the number of events folded by
  the partitions this instance won."
  [ds context projection]
  (let [s (db/schema-ident context)
        name (:name projection)
        n (partition-count projection)
        row (db/query-one ds [(str "SELECT caught_up_to, sync FROM " s ".projections WHERE name = ?") name])
        parent (or (:caught_up_to row) -1)
        hi (events/latest-sequence ds context)]
    (if (or (nil? row) (:sync row) (>= parent hi))
      0
      (let [progress (partition-progress ds context name)
            progress (if (every? #(contains? progress %) (range n))
                       progress
                       (do (seed-partitions! ds s name n parent)
                           (partition-progress ds context name)))
            ;; Watermarks another instance advanced under a different count
            ;; belong to another key-to-partition mapping: trusting them would
            ;; skip events for good. They are reset to the projection's
            ;; caught_up_to, as skilj resets them.
            progress (if (some (fn [[_ c]] (and c (not= c n))) (vals progress))
                       (do (log/warnf "skilj: projection %s/%s's partition count is %d here, %s in its stored progress - resetting its partition watermarks"
                                      context name n (vec (distinct (keep second (vals progress)))))
                           (db/execute! ds [(str "DELETE FROM " s ".projection_partition_progress"
                                                 " WHERE projection_name = ?") name])
                           (seed-partitions! ds s name n parent)
                           (partition-progress ds context name))
                       progress)
            effective (fn [p] (max parent (or (first (get progress p)) parent)))
            from (apply min (map effective (range n)))
            batch (filter #(<= (:sequence %) hi)
                          (events/read-events ds context {:after from :limit max-events-per-partition-tick
                                                          :types (vec (:consumes projection))}))
            batch-end (if (= max-events-per-partition-tick (count batch)) (:sequence (last batch)) hi)
            folded
            (reduce
             (fn [folded p]
               (if (>= (effective p) batch-end)
                 folded
                 (jdbc/with-transaction [tx ds]
                   (let [locked (lock-projection! tx context name projection true)]
                     (cond
                       (or (nil? locked) (:sync locked) (:paused locked)
                           (>= (or (:caught_up_to locked) -1) batch-end))
                       (reduced folded)

                       (not (:locked (db/query-one tx ["SELECT pg_try_advisory_xact_lock(hashtext(?)::bigint) AS locked"
                                                       (partition-lock-key context name p)])))
                       folded

                       :else
                       (let [after (max (effective p) (or (:caught_up_to locked) -1))
                             mine (filter #(> (:sequence %) after) batch)
                             keep? #(= p (partition-for-key % n))]
                         (doseq [e mine] (fold-event! tx context projection e false keep?))
                         (db/execute! tx [(str "INSERT INTO " s ".projection_partition_progress"
                                               " (projection_name, partition_index, caught_up_to,"
                                               " partition_count, updated_at)"
                                               " VALUES (?, ?, ?, ?, now())"
                                               " ON CONFLICT (projection_name, partition_index) DO UPDATE SET"
                                               " caught_up_to = GREATEST(" s ".projection_partition_progress.caught_up_to,"
                                               " EXCLUDED.caught_up_to), updated_at = now()")
                                          name p (max after batch-end) n])
                         (+ folded (count mine))))))))
             0
             (range n))
            rolled-up (:m (db/query-one ds [(str "SELECT MIN(caught_up_to) AS m FROM " s
                                                 ".projection_partition_progress"
                                                 " WHERE projection_name = ? AND partition_index < ?") name n]))]
        (when (and rolled-up (> rolled-up parent))
          (db/execute! ds [(str "UPDATE " s ".projections SET caught_up_to = ?"
                                " WHERE name = ? AND (caught_up_to IS NULL OR caught_up_to < ?)")
                           rolled-up name rolled-up]))
        folded))))

(defn catch-up!
  "Brings an async projection up to the latest committed event, or one batch
  closer. Returns the number of events folded; none while its live fold is
  paused, or once it is stored as sync. Safe beside other instances catching
  up the same projection: the row lock serializes them and `as_of_sequence`
  keeps an event from being folded twice. A projection with a
  `:partition-count` above 1 is caught up per partition instead (see the
  namespace docstring)."
  [ds context projection]
  (if (< 1 (partition-count projection))
    (catch-up-partitioned! ds context projection)
    (jdbc/with-transaction [tx ds]
      (let [row (lock-projection! tx context (:name projection) projection)
            from (or (:caught_up_to row) -1)
            hi (events/latest-sequence tx context)]
        (if (or (nil? row) (:sync row) (:paused row) (>= from hi))
          0
          (let [batch (filter #(<= (:sequence %) hi)
                              (events/read-events tx context {:after from :limit 500
                                                              :types (vec (:consumes projection))}))]
            (doseq [e batch] (fold-event! tx context projection e))
            (set-caught-up! tx context (:name projection)
                            (if (= 500 (count batch)) (:sequence (last batch)) hi))
            (count batch)))))))

(defn state
  "One instance's state (keywordized) with its position, or nil."
  [connectable context projection-name key]
  (when-let [row (db/query-one connectable
                               [(str "SELECT state, as_of_sequence, owner, updated_at FROM "
                                     (db/schema-ident context)
                                     ".projection_state WHERE projection_name = ? AND key = ?")
                                projection-name (str key)])]
    {:state (json/read-keywordized (:state row))
     :as-of-sequence (:as_of_sequence row)
     :owner (:owner row)
     :updated-at (db/->instant (:updated_at row))}))

;; --- rebuilds -------------------------------------------------------------------

(defn- fail [error msg data]
  (throw (ex-info msg (assoc data :skilj/error error))))

(defn- rebuild-row [connectable context name status]
  (let [s (db/schema-ident context)]
    (when-let [row (db/query-one connectable
                                 [(str "SELECT schema, schema_version, sync, caught_up_to FROM " s
                                       ".projection_rebuilds WHERE projection_name = ? AND status = ?")
                                  name status])]
      {:status (keyword status)
       :schema (:schema row)
       :schema-version (:schema_version row)
       :sync (:sync row)
       :caught-up-to (:caught_up_to row)
       :consumes (into (sorted-set)
                       (map :event_type_name)
                       (db/query connectable
                                 [(str "SELECT event_type_name FROM " s
                                       ".projection_rebuild_consumed_event_types"
                                       " WHERE projection_name = ? AND status = ?")
                                  name status]))})))

(defn rebuilds
  "The projection's staged and building rebuilds: `{:pending .. :building
  ..}`, each nil or `{:schema :schema-version :sync :consumes
  :caught-up-to}`."
  [connectable context name]
  {:pending (rebuild-row connectable context name "pending")
   :building (rebuild-row connectable context name "building")})

(defn replace-rebuild-consumed-types!
  [tx context name status consumes]
  (let [s (db/schema-ident context)]
    (db/execute! tx [(str "DELETE FROM " s ".projection_rebuild_consumed_event_types"
                          " WHERE projection_name = ? AND status = ?") name status])
    (doseq [t (sort consumes)]
      (db/execute! tx [(str "INSERT INTO " s ".projection_rebuild_consumed_event_types"
                            " (projection_name, status, event_type_name) VALUES (?, ?, ?)")
                       name status t]))))

(defn upsert-rebuild!
  "Stages (or restages) a rebuild at `status`, replacing the row already
  there: skilj's `upsert_projection_rebuild`. Its `caught_up_to` starts
  over, null."
  [tx context name status {:keys [schema schema-version sync consumes]}]
  (db/execute! tx [(str "INSERT INTO " (db/schema-ident context) ".projection_rebuilds"
                        " (projection_name, schema, schema_version, sync, caught_up_to, status)"
                        " VALUES (?, ?, ?, ?, NULL, ?)"
                        " ON CONFLICT (projection_name, status) DO UPDATE SET"
                        " schema = EXCLUDED.schema, schema_version = EXCLUDED.schema_version,"
                        " sync = EXCLUDED.sync, caught_up_to = EXCLUDED.caught_up_to")
                   name schema schema-version sync status])
  (replace-rebuild-consumed-types! tx context name status consumes))

(defn- delete-rebuild! [tx context name status]
  (let [s (db/schema-ident context)]
    (db/execute! tx [(str "DELETE FROM " s ".projection_rebuild_consumed_event_types"
                          " WHERE projection_name = ? AND status = ?") name status])
    (db/execute! tx [(str "DELETE FROM " s ".projection_rebuilds"
                          " WHERE projection_name = ? AND status = ?") name status])))

(defn- staged-for-change!
  "The pending rebuild, under the projection's row lock, which a restage
  takes too (skilj's `transition_projection_rebuild_to_building` and
  `delete_projection_rebuild`), so a rebuild, a discard and a restage never
  interleave."
  [tx context name verb]
  (when-not (db/query-one tx [(str "SELECT 1 FROM " (db/schema-ident context)
                                   ".projections WHERE name = ? FOR NO KEY UPDATE") name])
    (fail :unknown-projection (str "no projection " name " in " context)
          {:bounded-context context :projection name}))
  (when-not (db/query-one tx [(str "SELECT 1 FROM " (db/schema-ident context) ".projection_rebuilds"
                                   " WHERE projection_name = ? AND status = 'pending' FOR UPDATE") name])
    (fail :no-projection-rebuild-staged
          (str "projection " name " has no rebuild staged to " verb)
          {:bounded-context context :projection name}))
  (rebuild-row tx context name "pending"))

(defn rebuild!
  "skilj's RebuildProjection: the pending rebuild starts building, replaying
  the bounded context's stream from the start under the staged definition.
  A rebuild already building restarts under this one. Throws
  `:no-projection-rebuild-staged` when nothing is pending."
  [ds context name]
  (jdbc/with-transaction [tx ds]
    (let [staged (staged-for-change! tx context name "start")]
      (delete-rebuild! tx context name "pending")
      (upsert-rebuild! tx context name "building" staged))))

(defn discard-rebuild!
  "skilj's DiscardProjectionRebuild: the pending rebuild is dropped, and the
  live projection keeps its definition. Throws
  `:no-projection-rebuild-staged` when nothing is pending."
  [ds context name]
  (jdbc/with-transaction [tx ds]
    (staged-for-change! tx context name "discard")
    (delete-rebuild! tx context name "pending")))

(defn catch-up-rebuild!
  "Folds the projection's building rebuild forward with this instance's fold,
  in chunks of at most 500 events. Returns the number of events folded; 0
  when it is caught up or nothing is building. The first fold of a build
  discards state a restarted build left behind, under the rebuild row's
  lock."
  [ds context projection]
  (let [s (db/schema-ident context)
        name (:name projection)]
    (jdbc/with-transaction [tx ds]
      (if-let [row (db/query-one tx [(str "SELECT caught_up_to FROM " s ".projection_rebuilds"
                                          " WHERE projection_name = ? AND status = 'building'"
                                          " FOR NO KEY UPDATE") name])]
        (let [from (or (:caught_up_to row) -1)
              hi (events/latest-sequence tx context)]
          (if (>= from hi)
            0
            (let [batch (filter #(<= (:sequence %) hi)
                                (events/read-events tx context {:after from :limit 500
                                                                :types (vec (:consumes projection))}))]
              (when (nil? (:caught_up_to row))
                (db/execute! tx [(str "DELETE FROM " s ".projection_rebuild_state"
                                      " WHERE projection_name = ? AND status = 'building'") name]))
              (doseq [e batch] (fold-event! tx context projection e true))
              (db/execute! tx [(str "UPDATE " s ".projection_rebuilds SET caught_up_to = ?"
                                    " WHERE projection_name = ? AND status = 'building'"
                                    " AND (caught_up_to IS NULL OR caught_up_to < ?)")
                               (if (= 500 (count batch)) (:sequence (last batch)) hi) name
                               (if (= 500 (count batch)) (:sequence (last batch)) hi)])
              (count batch))))
        0))))

(defn promote-rebuild!
  "Promotes the projection's building rebuild once it has folded through the
  latest committed sequence - skilj's `promote_projection_rebuild`. Under
  the bounded context's sequence lock, so no event commits unseen between
  the check and the swap: the rebuild's definition and position replace the
  live projection's, its instances replace the live ones, and the rebuild
  rows are deleted. A pending rebuild staged meanwhile is left alone.
  Returns true when it promoted; false when the rebuild isn't caught up, is
  gone, or its rows are busy (it is tried again on the next tick)."
  [ds context name]
  (let [s (db/schema-ident context)
        promoted
        (try
          (jdbc/with-transaction [tx ds]
            (let [locked (:next_value (db/query-one tx [(str "SELECT next_value FROM " s
                                                             ".sequence FOR UPDATE")]))]
              ;; Without waiting: a catch-up holding these rows would hold up every
              ;; write to the context meanwhile, which waits on the sequence lock.
              (doseq [sql [(str "SELECT 1 FROM " s ".projections WHERE name = ? FOR UPDATE NOWAIT")
                           (str "SELECT 1 FROM " s ".projection_rebuilds"
                                " WHERE projection_name = ? AND status = 'building' FOR UPDATE NOWAIT")]]
                (db/query tx [sql name]))
              (let [row (db/query-one tx [(str "SELECT schema, schema_version, sync, caught_up_to FROM " s
                                               ".projection_rebuilds"
                                               " WHERE projection_name = ? AND status = 'building'") name])]
                (if (or (nil? row) (not= locked (or (:caught_up_to row) -1)))
                  false
                  (do
                    (db/execute! tx [(str "UPDATE " s ".projections SET schema = ?, schema_version = ?,"
                                          " sync = ?, caught_up_to = ? WHERE name = ?")
                                     (:schema row) (:schema_version row) (:sync row) (:caught_up_to row) name])
                    (db/execute! tx [(str "DELETE FROM " s ".projection_consumed_event_types"
                                          " WHERE projection_name = ?") name])
                    (db/execute! tx [(str "INSERT INTO " s ".projection_consumed_event_types"
                                          " (projection_name, event_type_name)"
                                          " SELECT projection_name, event_type_name FROM " s
                                          ".projection_rebuild_consumed_event_types"
                                          " WHERE projection_name = ? AND status = 'building'") name])
                    (db/execute! tx [(str "DELETE FROM " s ".projection_state WHERE projection_name = ?") name])
                    (db/execute! tx [(str "INSERT INTO " s ".projection_state"
                                          " (projection_name, key, state, owner, as_of_sequence, updated_at)"
                                          " SELECT projection_name, key, state, owner, as_of_sequence, updated_at"
                                          " FROM " s ".projection_rebuild_state"
                                          " WHERE projection_name = ? AND status = 'building'") name])
                    (db/execute! tx [(str "DELETE FROM " s ".projection_rebuild_state"
                                          " WHERE projection_name = ? AND status = 'building'") name])
                    (delete-rebuild! tx context name "building")
                    true)))))
          (catch java.sql.SQLException e
            (if (= "55P03" (.getSQLState e)) false (throw e))))]
    (when promoted
      (log/infof "skilj: promoted the rebuild of projection %s/%s" context name)
      (db/notify-registration-changed! ds))
    promoted))

(defn advance-rebuild!
  "Catches up the projection's building rebuild, if any, and promotes it once
  it is caught up. Returns true when it promoted."
  [ds context projection]
  (when (db/query-one ds [(str "SELECT 1 FROM " (db/schema-ident context) ".projection_rebuilds"
                               " WHERE projection_name = ? AND status = 'building'")
                          (:name projection)])
    (while (pos? (catch-up-rebuild! ds context projection)))
    (promote-rebuild! ds context (:name projection))))
