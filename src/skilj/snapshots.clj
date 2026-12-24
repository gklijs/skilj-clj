(ns skilj.snapshots
  "Summaries - skilj's snapshots (docs/architecture.md §19, §202): a fold
  keyed by one tag key, holding a state per value of it, that a command
  reads through a snapshot item in its consistency query instead of the
  value's whole history. Stored as skilj stores them, so Rust and Clojure
  instances declaring the same snapshot share its rows: one `snapshots` row
  per tag value, the progress of the background catch-up in
  `snapshot_progress` (and `snapshot_partition_progress`).

  A snapshot definition, declared on a bounded context (`:snapshots`):

    {:name \"AccountBalanceSnapshot\"   ; unique in the bounded context
     :tag-key \"account\"               ; the one tag key it is kept per
     :version 1                         ; bump when the fold or the state changes
     :initial {:balance 0}              ; the state before any event
     :fold (fn [state event] new-state) ; or :fold-for (fn [state tag-value event] ..)
     :owner-tag-key nil                 ; optional owner dimension, for inspectSnapshot
     :partition-count 1}                ; as a projection's, see skilj.projections

  Every event carrying a value of the tag key is folded into that value's
  state, whatever its type; an event carrying several values - a transfer
  between two accounts - into each value's state, `:fold-for` told which.
  Folds see stored payloads: sensitive fields stay encrypted. The state is
  JSON between folds, as skilj keeps it, so it must survive `skilj.json`
  round trips (keyword keys come back as keywords).

  A command reads it through a snapshot item (`skilj.core/snapshot-item`):
  decide's context gets `:snapshots`, `{snapshot-name {tag-value state}}`,
  each the stored row with every later event carrying the value folded on
  top - the same information as the events, as of the command's read and,
  on a conflict, again as of the lock. A stored row at another `:version`
  is never trusted: it counts as absent, and the value's whole history is
  folded instead.

  Retractions (docs/architecture.md §235): a state is the fold of its
  value's standing events. A retraction and what it retracts are passed
  over, and a state that already holds an event retracted since starts over
  from the value's history - in catch-up and in a command's read alike. A
  doubt carries its target's tags but leaves the state as it is (§236)."
  (:require [clojure.tools.logging :as log]
            [next.jdbc :as jdbc]
            [skilj.db :as db]
            [skilj.events :as events]
            [skilj.json :as json]
            [skilj.projections :as projections]
            [skilj.query :as q]
            [skilj.stances :as stances]))

;; --- definitions ------------------------------------------------------------------

(def every-value-fold
  "Set in every `snapshots.snapshot_version` skilj writes since it folds an
  event into every value of the tag key the event carries (it once folded it
  into the first only): a row without it is at no current version."
  (bit-shift-left 1 40))

(defn stored-version
  "The `snapshot_version` a row folded at `version` carries."
  [version]
  (bit-or (long version) every-value-fold))

(defn reported-version
  "The version a stored `snapshot_version` was folded at, as skilj reports
  it: 0 for a row from before `every-value-fold`."
  [stored]
  (if (zero? (bit-and (long stored) every-value-fold))
    0
    (bit-and-not (long stored) every-value-fold)))

(defn- initial-json [snapshot] (json/write-str (:initial snapshot)))

(defn- fold-json
  "One fold step, from state JSON to state JSON, as skilj's `fold_value`."
  [{:keys [fold fold-for] :as snapshot} state-json tag-value event]
  (let [state (json/read-keywordized state-json)]
    (json/write-str (cond fold-for (fold-for state tag-value event)
                          fold (fold state event)
                          :else state))))

(defn tag-values
  "The values of `tag-key` `event` carries, each once, in its order: the
  rows it folds into. A tag without a value has none."
  [event tag-key]
  (into [] (comp (filter #(= tag-key (:key %))) (keep :value) (distinct)) (:tags event)))

(defn- owner-of
  "skilj's `event_owner`: the value of the event's first tag of the owner
  key."
  [owner-tag-key event]
  (when owner-tag-key
    (some->> (:tags event) (some #(when (= owner-tag-key (:key %)) %)) :value)))

(def ^:private grounds #{"wrong_data_submitted" "processed_wrongly" "reinterpretation"})

(defn- position-of
  "The position a retraction's (keywordized) payload retracts, when it is
  one skilj reads as a `RetractionPayload`."
  [{:keys [position ground reason]}]
  (when (and (integer? position) (contains? grounds ground) (string? reason))
    position))

(defn retracted-position
  "The position `event` retracts, when it is a retraction."
  [event]
  (when (= stances/retracted-type (:event-type event))
    (position-of (:payload event))))

(defn doubt?
  "Whether `event` is an `EventDoubted` or a `DoubtLifted`: its fold is
  passed over."
  [event]
  (contains? #{stances/doubted-type stances/lifted-type} (:event-type event)))

(defn partition-count [snapshot] (max 1 (long (or (:partition-count snapshot) 1))))

(defn partition-lock-key
  "skilj's `snapshot_partition_lock_key`, so Rust and Clojure instances
  exclude each other."
  [context snapshot-name partition-index]
  (str "snapshot_partition:" context ":" snapshot-name ":" partition-index))

(defn- config-error [code message]
  (ex-info message {:skilj/error code}))

(defn- mapping-form [m] (q/mapping->json m))

(defn- query-item-refusals
  "skilj's `consistency_query_refusals` for one item of command type `name`
  in `bc`, as the reasons it gives."
  [declared type-names own query {:keys [event-types latest snapshot] item-mappings :tag-mappings}]
  (cond
    snapshot
    (if-let [s (get declared snapshot)]
      (if-not (= 1 (count item-mappings))
        [(str "a consistency_query() item for snapshot " snapshot
              " needs exactly one tag mapping, the value whose state it reads")]
        (let [m (first item-mappings)]
          (cond-> []
            (not= (:key m) (:tag-key s))
            (conj (str "a consistency_query() item for snapshot " snapshot " maps tag " (:key m)
                       ", but the snapshot is keyed by " (:tag-key s)))
            (or (seq event-types) (some? latest))
            (conj (str "a consistency_query() item for snapshot " snapshot " folds every event"
                       " carrying its tag, so it takes neither event types nor latest"))
            (not (own (mapping-form m)))
            (conj (str "consistency_query() tag " (:key m) " (field " (:field m)
                       ") isn't one of its tag_mappings()")))))
      [(str "consistency_query() names snapshot " snapshot ", which isn't registered in this bounded context")])

    (and (empty? event-types) (empty? item-mappings))
    (cond-> []
      (> (count query) 1)
      (conj (str "a consistency_query() item names neither event types nor tags, so it"
                 " matches nothing; QueryItemMapping::nothing() stands alone"))
      (some? latest)
      (conj "QueryItemMapping::nothing() reads no events, so it can't keep the latest of them"))

    :else
    (concat
     (when (= 0 latest)
       [(str "a consistency_query() item keeps the last 0 matching events;"
             " leave latest unset for every match")])
     (for [t event-types :when (not (type-names t))]
       (str "consistency_query() names event type " t ", which isn't registered in this bounded context"))
     (for [m item-mappings :when (not (own (mapping-form m)))]
       (str "consistency_query() tag " (:key m) " (field " (:field m) ") isn't one of its tag_mappings()")))))

(defn config-refusals
  "skilj's startup refusals of `contexts`' snapshots and consistency queries
  (`config_refusals`' `validate_consistency_queries`), every one in skilj's
  order: each snapshot well declared and uniquely named; each query naming
  only event types its bounded context declares and tag mappings of its
  command type, its nothing item alone and without latest, no latest of 0,
  and each snapshot item naming a declared snapshot, with exactly one tag
  mapping of the snapshot's key and neither types nor latest. Each is
  `{:code :message :bounded-context :kind :name :fields}`. A snapshot keyed
  by a blind tag erased with its subject is skilj.blind's refusal."
  [contexts]
  (concat
   (for [[bc {:keys [snapshots]}] (sort-by key contexts)
         r (concat
            (for [{:keys [name tag-key version fold fold-for owner-tag-key partition-count] :as s} snapshots
                  :when (not (and (string? name) (seq name) (string? tag-key) (seq tag-key)
                                  (integer? version) (<= 0 version) (< version every-value-fold)
                                  (contains? s :initial) (or (fn? fold) (fn? fold-for))
                                  (or (nil? owner-tag-key) (string? owner-tag-key))
                                  (or (nil? partition-count) (pos-int? partition-count))))]
              {:code :invalid-config :bounded-context bc :kind "snapshot" :name name :fields []
               :message (str "snapshot " name " in bounded context " bc " needs :name, :tag-key, :version"
                             " (an integer from 0 below 2^40), :initial and :fold or :fold-for")})
            (for [[n c] (sort-by key (frequencies (map :name snapshots))) :when (> c 1)]
              {:code :invalid-config :bounded-context bc :kind "snapshot" :name n :fields []
               :message (str "bounded context " bc " declares snapshot " n " twice")}))]
     r)
   (for [[bc {:keys [snapshots event-types command-types] :as definition}] (sort-by key contexts)
         :let [declared (into {} (map (juxt :name identity)) snapshots)
               type-names (into #{} (map :name) (concat event-types (stances/declarations definition)))]
         {:keys [name consistency-query tag-mappings]} (sort-by :name command-types)
         :when (seq consistency-query)
         :let [own (set (map mapping-form tag-mappings))]
         item consistency-query
         why (query-item-refusals declared type-names own consistency-query item)]
     {:code :invalid-consistency-query :bounded-context bc :kind "command_type" :name name :fields []
      :message (str "command type " name " in bounded context " bc ": " why)})))

(defn check-config!
  "Throws the first of skilj's startup refusals of `contexts`' snapshots and
  consistency queries (`config-refusals`), and of a snapshot keyed by a
  blind tag erased with its subject (`blind_snapshot_conflict`)."
  [contexts]
  (when-let [{:keys [code message]}
             (first (concat (config-refusals contexts)
                            (for [[bc {:keys [snapshots blind-tags]}] (sort-by key contexts)
                                  {:keys [tag-key erasure]} (sort-by :tag-key blind-tags)
                                  :when (map? erasure)
                                  s (sort (keep #(when (= tag-key (:tag-key %)) (:name %)) snapshots))]
                              {:code :blind-snapshot-conflict
                               :message (str "snapshot " s " in bounded context " bc " is keyed by blind tag " tag-key
                                             ", which is erased with its subject: the snapshot's rows would keep the hash")})))]
    (throw (config-error code message))))

;; --- a command's read ----------------------------------------------------------------

(defn- state-key
  "The `[snapshot tag-value]` state a query item reads, when it is a
  snapshot item whose tag derived a value."
  [{:keys [snapshot tags]}]
  (when (and snapshot (= 1 (count tags)))
    (when-let [v (:value (first tags))] [snapshot v])))

(defn- unregistered [name]
  (ex-info (str "a consistency_query() item names snapshot " name ", which this instance doesn't register")
           {:skilj/error :configuration :snapshot name}))

(defn- declared-snapshot [declared name]
  (or (get declared name) (throw (unregistered name))))

(defn- belongs?
  "Whether `event` belongs to `state`: it matches a snapshot item of `query`
  for that snapshot and value."
  [query {:keys [snapshot tag-value]} event]
  (boolean (some #(and (= snapshot (:snapshot %))
                       (= tag-value (:value (first (:tags %))))
                       (q/item-matches? % event))
                 query)))

(defn fold-into-states
  "Folds every event (in sequence order) past a state's `:folded-through`
  into each state it belongs to, skilj's `fold_into_snapshot_states`: a
  retraction and what it retracts are passed over, and so is a doubt, but
  each still moves the state's position."
  [declared query states events]
  (let [retracted (into #{} (keep retracted-position) events)]
    (reduce
     (fn [states event]
       (let [passed-over (or (contains? retracted (:sequence event))
                             (retracted-position event)
                             (doubt? event))]
         (mapv (fn [state]
                 (if (or (<= (:sequence event) (:folded-through state))
                         (not (belongs? query state event)))
                   state
                   (cond-> (assoc state :folded-through (:sequence event))
                     (not passed-over)
                     (assoc :state-json (fold-json (declared-snapshot declared (:snapshot state))
                                                   (:state-json state) (:tag-value state) event)))))
               states)))
     (vec states) events)))

(defn stale-states
  "The indexes of `states` a retraction among `events` makes wrong: it is
  past the state's position and retracts something at or before it, so what
  it retracts is already folded in - skilj's `states_holding_retracted_events`."
  [query states events]
  (into []
        (keep-indexed (fn [i state]
                        (when (some #(and (> (:sequence %) (:folded-through state))
                                          (some-> (retracted-position %) (<= (:folded-through state)))
                                          (belongs? query state %))
                                    events)
                          i)))
        states))

(defn- reset-state [declared state]
  (assoc state :state-json (initial-json (declared-snapshot declared (:snapshot state))) :folded-through -1))

(defn read-query
  "A command's read when its query has snapshot items, on `tx` (one
  consistent snapshot of the database): the stored row of every snapshot and
  tag value the items derive - one missing or at another version is the
  initial state at -1 - then one read of every item, a snapshot item's after
  its state's position, the others their whole history, up to the latest
  sequence. The events past each state's position are folded into it.
  Returns `{:events .. :covered .. :states ..}`; a state is `{:snapshot
  :tag-value :state-json :folded-through}`."
  [tx context declared query]
  (let [s (db/schema-ident context)
        covered (events/latest-sequence tx context)
        wanted (into [] (comp (keep state-key) (distinct)) query)
        states (mapv (fn [[name value]]
                       (let [snapshot (declared-snapshot declared name)
                             row (db/query-one tx [(str "SELECT as_of_sequence, state::text AS state FROM " s
                                                        ".snapshots WHERE snapshot_name = ? AND tag_key = ?"
                                                        " AND tag_value = ? AND snapshot_version = ?")
                                                   name (:tag-key snapshot) value
                                                   (stored-version (:version snapshot))])]
                         {:snapshot name :tag-value value
                          :state-json (if row (:state row) (initial-json snapshot))
                          :folded-through (if row (:as_of_sequence row) -1)}))
                     wanted)
        position (fn [states item]
                   (if-let [k (state-key item)]
                     (:folded-through (some #(when (= k [(:snapshot %) (:tag-value %)]) %) states))
                     -1))]
    ;; A stored row can hold an event retracted since it was folded. Each pass
    ;; resets at least one state, and a state at -1 holds nothing, so this ends.
    (loop [states states]
      (let [read (events/matching tx context query {:afters (mapv #(position states %) query) :up-to covered})
            stale (stale-states query states read)]
        (if (seq stale)
          (recur (reduce #(update %1 %2 (partial reset-state declared)) states stale))
          {:events read :covered covered :states (fold-into-states declared query states read)})))))

(defn states-boundary
  "The highest position any state holds its value's events through: a
  snapshot item's part of the consistency boundary. nil for none."
  [states]
  (let [positions (filter #(<= 0 %) (map :folded-through states))]
    (when (seq positions) (apply max positions))))

(defn decision-states
  "The states as decide's context hands them: `{snapshot-name {tag-value
  state}}`, each state as stored JSON reads back."
  [states]
  (reduce (fn [m {:keys [snapshot tag-value state-json]}]
            (assoc-in m [snapshot tag-value] (json/read-keywordized state-json)))
          {} states))

(defn retracted-meanwhile-error [context]
  (ex-info (str "a retraction in bounded context `" context "` reached a snapshot this command read; retry")
           {:skilj/error :snapshot-retracted-meanwhile :bounded-context context}))

;; --- background catch-up -------------------------------------------------------------

(def ^:private max-events-per-tick
  "skilj's `MAX_EVENTS_PER_CATCH_UP_TICK`, and `MAX_EVENTS_PER_PARTITION_TICK`."
  1000)

(def ^:private events-per-transaction
  "skilj's `CATCH_UP_EVENTS_PER_TRANSACTION`."
  100)

(def ^:private refold-page 1000)

(defn- folding
  "Calls `f`, and on failure records `index` as the event the fold failed
  at before rethrowing."
  [reached index f]
  (try (f)
       (catch Exception e
         (vreset! reached index)
         (throw e))))

(defn- refold-histories!
  "Folds each value of `refold` - value to its chunk events' `[sequence
  index]`, in order - from the initial state over every event carrying it up
  to its last chunk event, into `rows`: skilj's `refold_snapshot_histories`.
  One paged read covers every value. Retractions, what they retract and
  doubts are passed over. A fold that fails records the first of the value's
  chunk events at or after the failing one."
  [tx context snapshot refold rows reached]
  (let [s (db/schema-ident context)
        {:keys [tag-key owner-tag-key]} snapshot
        through-of (fn [planned] (first (peek planned)))
        through-all (apply max (map through-of (vals refold)))
        values (into-array String (sort (keys refold)))
        retracted (into #{}
                        (keep #(position-of (json/read-keywordized (:payload %))))
                        (db/query tx [(str "SELECT payload FROM " s ".events WHERE sequence IN (SELECT sequence FROM "
                                           s ".event_tags WHERE tag_key = ? AND tag_value = ANY(?::text[])"
                                           " AND event_type_name = ? AND sequence <= ?)")
                                      tag-key values stances/retracted-type through-all]))
        rows (reduce-kv (fn [rows value planned]
                          (assoc rows value (assoc (get rows value)
                                                   :state (initial-json snapshot) :owner nil
                                                   :as-of (through-of planned) :history-through (through-of planned)
                                                   :folded true)))
                        rows refold)]
    (loop [after -1 rows rows]
      (let [page (events/select-events tx context
                                       (str "WHERE sequence IN (SELECT DISTINCT sequence FROM " s ".event_tags"
                                            " WHERE tag_key = ? AND tag_value = ANY(?::text[])"
                                            " AND sequence > ? AND sequence <= ? ORDER BY sequence LIMIT ?)"
                                            " ORDER BY sequence")
                                       [tag-key values after through-all refold-page])
            rows (reduce
                  (fn [rows event]
                    (if (or (contains? retracted (:sequence event)) (retracted-position event) (doubt? event))
                      rows
                      (reduce (fn [rows value]
                                (if-let [[_ index] (some #(when (>= (first %) (:sequence event)) %) (get refold value))]
                                  (let [row (get rows value)
                                        state (folding reached index #(fold-json snapshot (:state row) value event))]
                                    (assoc rows value (cond-> (assoc row :state state)
                                                        (owner-of owner-tag-key event)
                                                        (assoc :owner (owner-of owner-tag-key event)))))
                                  rows))
                              rows (tag-values event tag-key))))
                  rows page)]
        (if (= refold-page (count page))
          (recur (:sequence (peek page)) rows)
          rows)))))

(defn- upsert-rows! [tx s name tag-key version rows owner-on-conflict]
  (when (seq rows)
    (db/execute! tx [(str "INSERT INTO " s ".snapshots (snapshot_name, tag_key, tag_value, snapshot_version,"
                          " as_of_sequence, state, owner, updated_at)"
                          " SELECT ?, ?, u.tag_value, ?, u.as_of_sequence, u.state::jsonb, u.owner, now()"
                          " FROM unnest(?::text[], ?::text[], ?::text[], ?::bigint[])"
                          " AS u(tag_value, state, owner, as_of_sequence)"
                          " ON CONFLICT (snapshot_name, tag_key, tag_value) DO UPDATE SET"
                          " snapshot_version = EXCLUDED.snapshot_version, state = EXCLUDED.state,"
                          " owner = " owner-on-conflict ", as_of_sequence = EXCLUDED.as_of_sequence,"
                          " updated_at = now()"
                          " WHERE " s ".snapshots.snapshot_version IS DISTINCT FROM EXCLUDED.snapshot_version"
                          " OR " s ".snapshots.as_of_sequence < EXCLUDED.as_of_sequence")
                     name tag-key version
                     (into-array String (map first rows))
                     (into-array String (map (comp :state second) rows))
                     (into-array String (map (comp :owner second) rows))
                     (into-array Long (map (comp long :as-of second) rows))])))

(defn- fold-chunk!
  "Folds the events of `chunk` past `after` into the snapshot's rows on `tx`,
  each touched row locked once and written once - skilj's
  `fold_snapshot_chunk_in_tx`. `partition`, `[index count]`, keeps only the
  tag values hashing to it. A row missing or at another version starts at
  the initial state at -1, and so does one a retraction in the chunk reaches;
  such a row is refolded from its value's whole history. A failing fold
  records the chunk index it failed at in `reached`."
  [tx context snapshot chunk after partition reached]
  (let [s (db/schema-ident context)
        {:keys [name tag-key owner-tag-key]} snapshot
        version (stored-version (:version snapshot))
        chunk (vec chunk)
        planned (vec (for [[i event] (map-indexed vector chunk)
                           :when (> (:sequence event) after)
                           value (tag-values event tag-key)
                           :when (or (nil? partition)
                                     (= (first partition) (projections/partition-for-key value (second partition))))]
                       [i value]))]
    (when (seq planned)
      (let [values (vec (sort (distinct (map second planned))))
            locked (db/query tx [(str "SELECT tag_value, snapshot_version, as_of_sequence, state::text AS state FROM " s
                                      ".snapshots WHERE snapshot_name = ? AND tag_key = ? AND tag_value = ANY(?::text[])"
                                      " ORDER BY tag_value FOR NO KEY UPDATE")
                                 name tag-key (into-array String values)])
            fresh {:as-of -1 :state (initial-json snapshot) :owner nil :history-through nil :folded false}
            rows (into (zipmap values (repeat fresh))
                       (map (fn [{:keys [tag_value snapshot_version as_of_sequence state]}]
                              [tag_value (if (= version snapshot_version)
                                           (assoc fresh :as-of as_of_sequence :state state)
                                           fresh)]))
                       locked)
            ;; A retraction this row hasn't seen yet: what it retracts may be in
            ;; the state, and a fold can't be undone, so the row starts over.
            rows (reduce (fn [rows [i value]]
                           (let [event (chunk i)]
                             (if (and (retracted-position event) (< (:as-of (rows value)) (:sequence event)))
                               (assoc-in rows [value :as-of] -1)
                               rows)))
                         rows planned)
            refold (reduce (fn [refold [i value]]
                             (if (= -1 (:as-of (rows value)))
                               (update refold value (fnil conj []) [(:sequence (chunk i)) i])
                               refold))
                           {} planned)
            rows (if (seq refold) (refold-histories! tx context snapshot refold rows reached) rows)
            rows (reduce
                  (fn [rows [i value]]
                    (let [event (chunk i)
                          row (rows value)
                          sequence (:sequence event)]
                      (cond
                        (some-> (:history-through row) (>= sequence)) rows
                        ;; Another instance may have folded the row past it already.
                        (>= (:as-of row) sequence) rows
                        :else
                        (assoc rows value
                               (cond-> (assoc row :as-of sequence :folded true)
                                 (not (doubt? event))
                                 (assoc :state (folding reached i #(fold-json snapshot (:state row) value event)))
                                 (owner-of owner-tag-key event)
                                 (assoc :owner (owner-of owner-tag-key event)))))))
                  rows planned)
            written (sort-by first (filter (comp :folded second) rows))
            {refolded true ordinary false} (group-by (comp some? :history-through second) written)]
        ;; A refolded row's owner comes from its whole standing history, so it
        ;; is authoritative, none included; an ordinary fold keeps an owner a
        ;; chunk without the owner tag doesn't name.
        (upsert-rows! tx s name tag-key version ordinary
                      (str "CASE WHEN " s ".snapshots.snapshot_version = EXCLUDED.snapshot_version"
                           " THEN COALESCE(EXCLUDED.owner, " s ".snapshots.owner) ELSE EXCLUDED.owner END"))
        (upsert-rows! tx s name tag-key version refolded "EXCLUDED.owner")))))

(defn- progress-of [ds context]
  (into {} (map (juxt :snapshot_name :caught_up_to))
        (db/query ds [(str "SELECT snapshot_name, caught_up_to FROM " (db/schema-ident context) ".snapshot_progress")])))

(defn- fold-chunks!
  "Folds `chunk` into every snapshot of `snapshots` (sorted by name) whose
  progress is before its end, and moves their progress to its end, in one
  transaction: skilj's `fold_snapshots_chunk`. Throws `{::reached i}` with
  the cause when a fold fails."
  [ds context snapshots progress chunk]
  (let [reached (volatile! 0)
        chunk-end (:sequence (peek chunk))
        s (db/schema-ident context)]
    (try
      (jdbc/with-transaction [tx ds]
        (doseq [snapshot (sort-by :name snapshots)
                :let [after (get progress (:name snapshot) -1)]
                :when (< after chunk-end)]
          (fold-chunk! tx context snapshot chunk after nil reached)
          (db/execute! tx [(str "INSERT INTO " s ".snapshot_progress (snapshot_name, caught_up_to) VALUES (?, ?)"
                                " ON CONFLICT (snapshot_name) DO UPDATE SET caught_up_to = EXCLUDED.caught_up_to")
                           (:name snapshot) chunk-end])))
      (catch Exception e
        (throw (ex-info "snapshot fold failed" {::reached @reached} e))))))

(defn- catch-up-unpartitioned!
  [ds context snapshots progress-from-db latest]
  (let [progress (into {} (map (fn [{:keys [name]}] [name (get progress-from-db name -1)])) snapshots)
        from (if (seq progress) (apply min (vals progress)) latest)
        batch (if (or (empty? snapshots) (>= from latest))
                []
                (events/read-events ds context {:after from :limit max-events-per-tick}))]
    (loop [chunks (partition-all events-per-transaction batch) progress progress]
      (when-let [chunk (some-> (first chunks) vec)]
        (let [failure (try (fold-chunks! ds context snapshots progress chunk) nil
                           (catch clojure.lang.ExceptionInfo e
                             (if (contains? (ex-data e) ::reached) e (throw e))))]
          (if failure
            ;; The events before a failing one in its chunk are still folded,
            ;; in a shorter chunk - shorter again if that fails earlier.
            (do (loop [end (::reached (ex-data failure))]
                  (when (pos? end)
                    (let [retry (try (fold-chunks! ds context snapshots progress (subvec chunk 0 end)) nil
                                     (catch clojure.lang.ExceptionInfo e
                                       (if (contains? (ex-data e) ::reached) e (throw e))))]
                      (when retry
                        (if (< (::reached (ex-data retry)) end)
                          (recur (::reached (ex-data retry)))
                          (throw (ex-cause retry)))))))
                (throw (ex-cause failure)))
            (let [end (:sequence (peek chunk))]
              (recur (rest chunks) (update-vals progress #(max % end))))))))
    (count batch)))

(defn- partition-progress [ds s name]
  (into {} (map (juxt :partition_index (juxt :caught_up_to :partition_count)))
        (db/query ds [(str "SELECT partition_index, caught_up_to, partition_count FROM " s
                           ".snapshot_partition_progress WHERE snapshot_name = ?") name])))

(defn- seed-partitions! [ds s name n parent]
  (db/execute! ds [(str "INSERT INTO " s ".snapshot_partition_progress"
                        " (snapshot_name, partition_index, caught_up_to, partition_count, updated_at)"
                        " SELECT ?, gs, ?, ?, now() FROM generate_series(0, ?::int - 1) AS gs"
                        " ON CONFLICT (snapshot_name, partition_index) DO NOTHING")
                   name parent n n]))

(defn- catch-up-partitioned!
  "One tick of skilj's `catch_up_partitioned_snapshot` for one snapshot:
  missing partition progress seeded at the snapshot's progress, watermarks
  of another partition count reset, one batch of events read, and each
  partition behind it this instance wins the advisory lock for folded and
  recorded in one transaction. Then the snapshot's progress is raised to
  the lowest partition's. Returns the events the won partitions folded."
  [ds context snapshot parent latest]
  (let [s (db/schema-ident context)
        name (:name snapshot)
        n (partition-count snapshot)
        parent (or parent -1)]
    (if (>= parent latest)
      0
      (let [progress (partition-progress ds s name)
            progress (if (every? #(contains? progress %) (range n))
                       progress
                       (do (seed-partitions! ds s name n parent) (partition-progress ds s name)))
            progress (if (some (fn [[_ c]] (and c (not= c n))) (vals progress))
                       (do (log/warnf "skilj: snapshot %s/%s's partition count is %d here, %s in its stored progress - resetting its partition watermarks"
                                      context name n (vec (distinct (keep second (vals progress)))))
                           (db/execute! ds [(str "DELETE FROM " s ".snapshot_partition_progress WHERE snapshot_name = ?") name])
                           (seed-partitions! ds s name n parent)
                           (partition-progress ds s name))
                       progress)
            effective (fn [p] (max parent (or (first (get progress p)) parent)))
            from (apply min (map effective (range n)))
            batch (if (>= from latest) [] (events/read-events ds context {:after from :limit max-events-per-tick}))
            folded
            (if (empty? batch)
              0
              (let [batch-end (:sequence (peek batch))]
                (reduce
                 (fn [folded p]
                   (if (>= (effective p) batch-end)
                     folded
                     (jdbc/with-transaction [tx ds]
                       (if-not (:locked (db/query-one tx ["SELECT pg_try_advisory_xact_lock(hashtext(?)::bigint) AS locked"
                                                          (partition-lock-key context name p)]))
                         folded
                         (let [after (effective p)]
                           (fold-chunk! tx context snapshot batch after [p n] (volatile! 0))
                           (db/execute! tx [(str "INSERT INTO " s ".snapshot_partition_progress"
                                                 " (snapshot_name, partition_index, caught_up_to, partition_count, updated_at)"
                                                 " VALUES (?, ?, ?, ?, now())"
                                                 " ON CONFLICT (snapshot_name, partition_index) DO UPDATE SET"
                                                 " caught_up_to = GREATEST(" s ".snapshot_partition_progress.caught_up_to,"
                                                 " EXCLUDED.caught_up_to), updated_at = now()")
                                            name p (max after batch-end) n])
                           (+ folded (count (filter #(> (:sequence %) after) batch))))))))
                 0 (range n))))
            rolled-up (:m (db/query-one ds [(str "SELECT MIN(caught_up_to) AS m FROM " s ".snapshot_partition_progress"
                                                 " WHERE snapshot_name = ? AND partition_index < ?") name n]))]
        (when (and rolled-up (> rolled-up parent))
          (db/execute! ds [(str "INSERT INTO " s ".snapshot_progress (snapshot_name, caught_up_to) VALUES (?, ?)"
                                " ON CONFLICT (snapshot_name) DO UPDATE SET caught_up_to ="
                                " GREATEST(" s ".snapshot_progress.caught_up_to, EXCLUDED.caught_up_to)")
                           name rolled-up]))
        folded))))

(defn catch-up!
  "One tick of skilj's `catch_up_snapshots` for the declared `snapshots` of
  `context`: the unpartitioned ones fold the next batch of events together,
  a chunk per transaction, then each partitioned one its partitions. Safe
  beside other instances, Rust or Clojure: a row is only written forward
  (`as_of_sequence`) or at a new version. Returns the number of events
  processed, 0 once caught up."
  [ds context snapshots]
  (if (empty? snapshots)
    0
    (let [latest (events/latest-sequence ds context)
          progress (progress-of ds context)
          {partitioned true unpartitioned false} (group-by #(< 1 (partition-count %)) snapshots)]
      (+ (catch-up-unpartitioned! ds context unpartitioned progress latest)
         (reduce + 0 (for [snapshot (sort-by :name partitioned)]
                       (catch-up-partitioned! ds context snapshot (get progress (:name snapshot)) latest)))))))

;; --- inspection ----------------------------------------------------------------------

(defn stored-row
  "The stored row of `snapshot` for `tag-value`, or nil: `{:version
  :as-of-sequence :state-json :owner :updated-at}`, the version as skilj
  reports it."
  [connectable context snapshot tag-value]
  (when-let [row (db/query-one connectable
                               [(str "SELECT snapshot_version, as_of_sequence, state::text AS state, owner, updated_at FROM "
                                     (db/schema-ident context) ".snapshots"
                                     " WHERE snapshot_name = ? AND tag_key = ? AND tag_value = ?")
                                (:name snapshot) (:tag-key snapshot) tag-value])]
    {:version (reported-version (:snapshot_version row))
     :as-of-sequence (:as_of_sequence row)
     :state-json (:state row)
     :owner (:owner row)
     :updated-at (db/->instant (:updated_at row))}))

(defn attach
  "`contexts` with each command type given its bounded context's declared
  snapshots by name (`:snapshot-defs`), for its submissions to read."
  [contexts]
  (update-vals contexts
               (fn [{:keys [snapshots] :as definition}]
                 (if (seq snapshots)
                   (let [by-name (into {} (map (juxt :name identity)) snapshots)]
                     (update definition :command-types (partial mapv #(assoc % :snapshot-defs by-name))))
                   definition))))
