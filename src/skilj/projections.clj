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
     :live-fold-compatible false}     ; see below

  The same projection declared by a Rust and a Clojure instance must fold
  the same way: both write the rows, and either may fold a given event.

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
  meaning."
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
  staged while this waited is seen."
  [tx context name declared]
  (when-let [row (db/query-one tx [(str "SELECT caught_up_to, sync, schema FROM " (db/schema-ident context)
                                        ".projections WHERE name = ? FOR NO KEY UPDATE") name])]
    (assoc row :paused
           (cond
             (:live-fold-compatible declared) false
             (and declared (not= (schema/schema-text (:schema declared)) (:schema row))) true
             :else (boolean (rebuild-staged? tx context name))))))

(defn- paused! [name]
  (throw (ex-info (str "projection " name " has a rebuild staged or building, or this instance"
                       " declares a different schema than the live one; its live fold is paused")
                  {:skilj/error :live-fold-paused :projection name})))

(defn fold-event!
  "Folds `event` (already inserted on `tx`) into the projection's instances,
  skipping an instance that already holds it. With `rebuild?`, into the
  building rebuild's instances (`projection_rebuild_state`) instead."
  ([tx context projection event] (fold-event! tx context projection event false))
  ([tx context projection event rebuild?]
   (let [schema (db/schema-ident context)
         table (str schema (if rebuild? ".projection_rebuild_state" ".projection_state"))
         status (when rebuild? " AND status = 'building'")
         ks (sort (instance-keys projection event))]
     (when (seq ks)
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
                                (if state (json/read-keywordized state) (:initial projection))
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

(defn catch-up!
  "Brings an async projection up to the latest committed event. Returns the
  number of events folded; none while its live fold is paused, or once it is
  stored as sync. Safe beside other instances catching up the same
  projection: the row lock serializes them and `as_of_sequence` keeps an
  event from being folded twice."
  [ds context projection]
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
          (count batch))))))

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

(defn- staged-for-change! [tx context name verb]
  (when-not (db/query-one tx [(str "SELECT 1 FROM " (db/schema-ident context)
                                   ".projections WHERE name = ?") name])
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
