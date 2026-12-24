(ns skilj.master-keys
  "The master keys' lifecycle, as skilj does it (docs/architecture.md §230):
  one `encryption_master_keys` row per key - the default key and every
  bounded context's own - recorded in the admin context's trail.

  Requested from GraphQL: a rotation adds a version at the provider
  (`rotate!`), an assignment gives a bounded context a key of its own
  (`assign!`). In the background, every instance runs `tick!` each check
  interval (a minute): it records a provider version past the recorded one
  (a key's first use, or a rotation made outside skilj), makes a scheduled
  rotation that is due, rewraps every data key behind the version in use -
  the data key stays the same, so nothing it encrypted is rewritten - and,
  after the grace period, retires the versions below at the provider. A
  bounded-context key nothing uses any more is deleted once nothing is
  wrapped by it and the grace has passed: at the provider when skilj created
  it, otherwise only let go of. Rust and Clojure instances share the locks,
  so they do each step once between them."
  (:require [clojure.tools.logging :as log]
            [next.jdbc :as jdbc]
            [skilj.db :as db]
            [skilj.encryption :as enc]
            [skilj.events :as events]
            [skilj.ids :as ids]
            [skilj.json :as json])
  (:import (java.sql Connection SQLException)
           (java.time Duration Instant OffsetDateTime ZoneOffset)))
(defn- fail [error msg & [data]] (throw (ex-info msg (merge {:skilj/error error} data))))

(defn- row-not-found []
  (throw (ex-info "a record this request needed no longer exists"
                  {:skilj.graphql/code "database_error"
                   :skilj.graphql/message "a record this request needed no longer exists"})))

(def ^:private tag-fields
  {"EncryptionKeyAssigned" [["master_key" "provider"] ["bounded_context" "bounded_context"]]
   "EncryptionDataKeysRewrapped" [["master_key" "provider"] ["bounded_context" "bounded_context"]]})

(defn- record!
  "skilj's master key trail: an event of `kind` in the admin context,
  tagged by its provider (and bounded context), client \"system\"."
  [tx kind payload]
  (let [sequence (inc (:next_value (db/query-one tx ["SELECT next_value FROM bc_admin.sequence FOR UPDATE"])))]
    (db/execute! tx ["UPDATE bc_admin.sequence SET next_value = ?" sequence])
    (events/insert-event! tx "admin"
                          {:sequence sequence :event-type kind :payload-json (json/write-str payload)
                           :tags (mapv (fn [[k f]] {:key k :value (get payload f)})
                                       (get tag-fields kind [["master_key" "provider"]]))
                           :metadata {:type kind :version 1 :client-id "system" :created-at (.toInstant (ids/now))
                                      :correlation-id (ids/token-id) :causation-id nil}
                           :origin {:kind "skilj_recorded"}})))

(defn- lock-key! [tx provider]
  (db/query-one tx ["SELECT pg_advisory_xact_lock(hashtext('skilj_encryption_master_key:' || ?)) AS l" provider]))

(defn state
  "The key's row in `encryption_master_keys`, or nil."
  [connectable provider]
  (db/query-one connectable ["SELECT * FROM encryption_master_keys WHERE provider = ?" provider]))

(defn context-key
  "skilj's `existing_bounded_context_key`: the key assigned to the bounded
  context (nil for the default); not found when the context doesn't exist."
  [connectable context]
  (let [row (db/query-one connectable ["SELECT a.key FROM bounded_contexts c LEFT JOIN encryption_key_assignments a
                                        ON a.bounded_context = c.name WHERE c.name = ?" context])]
    (if row (:key row) (row-not-found))))

(def default-rotation
  "skilj's `MasterKeyRotation::default()`: rotated only on request, the
  versions below retired 30 days after the rewrap, checked every minute."
  {:every nil :retire-after (Duration/ofDays 30) :check-interval (Duration/ofMinutes 1)})

(defn rotation-config
  "`:master-key-rotation` over the defaults, refused as skilj's `build()`
  refuses it: a zero check interval or a zero `:every`."
  [overrides]
  (let [{:keys [every check-interval] :as r} (merge default-rotation overrides)]
    (when (or (nil? check-interval) (.isZero ^Duration check-interval) (.isNegative ^Duration check-interval))
      (fail :invalid-master-key-configuration "master_key_rotation's check_interval must be more than zero"))
    (when (and every (or (.isZero ^Duration every) (.isNegative ^Duration every)))
      (fail :invalid-master-key-configuration "master_key_rotation's every must be more than zero"))
    r))

(def ^:private latest-instant
  "jiff's `Timestamp::MAX`, which skilj saturates at."
  (Instant/parse "9999-12-30T22:00:00.999999Z"))

(defn- plus-capped ^Instant [^Instant t ^Duration d]
  (try (let [r (.plus t d)] (if (.isAfter r latest-instant) latest-instant r))
       (catch java.time.DateTimeException _ latest-instant)
       (catch ArithmeticException _ latest-instant)))

(defn- odt ^OffsetDateTime [v] (OffsetDateTime/ofInstant (db/->instant v) ZoneOffset/UTC))

(defn- update-count [result] (or (:next.jdbc/update-count (first result)) 0))

(defn states
  "Every key's state row, the default key's first."
  [connectable]
  (db/query connectable ["SELECT * FROM encryption_master_keys ORDER BY key NULLS FIRST, provider"]))

(defn- locked-state [tx provider]
  (db/query-one tx ["SELECT * FROM encryption_master_keys WHERE provider = ? FOR UPDATE" provider]))

(defn- rotate-inner!
  "skilj's `rotate_master_key_inner`: records a new version of `provider`'s
  key in use, with `EncryptionMasterKeyRotated`, under the key's advisory
  lock. `:record` (a reason) records the provider's latest version when it
  is past the recorded one, asking the provider before any lock;
  `:rotate` (a reason) rotates at the provider first. `:due`, a Duration,
  rotates only once the rewrap is done and that long has passed since the
  last rotation, checked under the lock. Returns the version, or nil when
  nothing was done."
  [ds provider key {:keys [record rotate retire-immediately actor-role-id due bounded-context]}]
  (let [pname (:name provider)
        asked (when record
                (let [versions ((:versions provider))
                      recorded (state ds pname)]
                  (if (and recorded (>= (:version recorded) (:latest versions))) ::recorded versions)))]
    (when-not (= ::recorded asked)
      (jdbc/with-transaction [tx ds]
        (lock-key! tx pname)
        (let [current (locked-state tx pname)
              now (ids/now)]
          ;; A context-scoped rotation goes on only while the context is there
          ;; and still uses the key it was chosen for.
          (when bounded-context
            (when (not= key (context-key tx bounded-context)) (row-not-found)))
          (cond
            ;; A bounded-context key's row is made by its assignment and
            ;; removed with the key: never made again here.
            (and key (nil? current))
            (if (and rotate (nil? due)) (row-not-found) nil)

            (and due current (or (nil? (:rewrapped_at current))
                                 (.isAfter (plus-capped (db/->instant (:rotated_at current)) due) (.toInstant now))))
            nil

            (and record current (>= (:version current) (:latest asked)))
            nil

            :else
            (let [version (if record (:latest asked) ((:rotate provider)))
                  retired-below (cond current (:retired_below current)
                                      asked (:min-decryption asked)
                                      :else (:min-decryption ((:versions provider))))]
              (db/execute! tx ["INSERT INTO encryption_master_keys (provider, key, version, rotated_at, retire_immediately,
                                rewrapped_at, retired_below) VALUES (?, ?, ?, ?, ?, NULL, ?)
                                ON CONFLICT (provider) DO UPDATE SET version = EXCLUDED.version,
                                rotated_at = EXCLUDED.rotated_at, retire_immediately = EXCLUDED.retire_immediately,
                                rewrapped_at = NULL"
                               pname key (int version) now (boolean retire-immediately) (int retired-below)])
              (record! tx "EncryptionMasterKeyRotated"
                       {"provider" pname "version" version "previous_version" (:version current)
                        "reason" (or record rotate) "retire_immediately" (boolean retire-immediately)
                        "actor_role_id" actor-role-id})
              version)))))))

(defn rotate!
  "skilj's `rotate_master_key` (a requested rotation) of `provider` (key name
  `key`, nil for the default), or `rotate_master_key_for_bounded_context`
  when `:bounded-context` is given. Returns the new version."
  [ds provider key {:keys [retire-immediately actor-role-id bounded-context]}]
  (rotate-inner! ds provider key {:rotate "requested" :retire-immediately retire-immediately
                                  :actor-role-id actor-role-id :bounded-context bounded-context}))

(defn record-key-in-use!
  "skilj's `record_key_in_use`: the key's latest version recorded as the one
  in use when none is recorded yet (`adopted`), or a rotation made outside
  skilj (`external`). Returns the version recorded, or nil."
  [ds provider key]
  (let [reason (if (state ds (:name provider)) "external" "adopted")
        version (rotate-inner! ds provider key {:record reason})]
    (when version
      (log/infof "skilj: encryption master key %s version %d recorded as in use (%s)" (:name provider) version reason))
    version))

(defn- missing-schema? [^SQLException e] (contains? #{"42P01" "3F000"} (.getSQLState e)))

;; --- startup's check of the stored data keys ---------------------------------------

(def ^:private key-probes
  "How many of a bounded context's newest data keys per key startup tries to
  unwrap, to tell the key's material apart from another with its name."
  5)

(def ^:private legacy-probes
  "How many of a bounded context's newest legacy data keys startup tries the
  legacy master key on."
  5)

(defn- stored-providers
  "skilj's `stored_providers`: the distinct keys named on the context's
  active data keys, one index probe per key, and whether any is from before
  key providers."
  [ds context]
  (let [schema (db/schema-ident context)]
    [(mapv :provider
           (db/query ds [(str "WITH RECURSIVE named(provider) AS ("
                              " (SELECT key_provider FROM " schema ".encryption_keys"
                              "  WHERE status = 'active' AND key_provider IS NOT NULL"
                              "  AND unreadable_since IS NULL"
                              "  ORDER BY key_provider LIMIT 1)"
                              " UNION ALL"
                              " SELECT (SELECT k.key_provider FROM " schema ".encryption_keys k"
                              "         WHERE k.status = 'active' AND k.key_provider > named.provider"
                              "         AND k.unreadable_since IS NULL"
                              "         ORDER BY k.key_provider LIMIT 1)"
                              " FROM named WHERE named.provider IS NOT NULL"
                              ") SELECT provider FROM named WHERE provider IS NOT NULL")]))
     (:legacy (db/query-one ds [(str "SELECT EXISTS (SELECT 1 FROM " schema ".encryption_keys"
                                     " WHERE status = 'active' AND key_provider IS NULL AND wrapped_key IS NOT NULL"
                                     " AND unreadable_since IS NULL) AS legacy")]))]))

(defn- probe
  "One startup unwrap of a stored data key: `:read`, `:refused` (the
  ciphertext refused: other key material), `:retired` (says nothing about
  the material) or `:no-verdict` (the provider didn't answer)."
  [provider {:keys [wrapped_key master_key_version]}]
  (try ((:unwrap provider) {:version master_key_version :ciphertext wrapped_key})
       :read
       (catch clojure.lang.ExceptionInfo e
         (case (:skilj/error (ex-data e))
           :encryption-decrypt-failed :refused
           :encryption-key-version-retired :retired
           (do (log/warnf "skilj: could not check the data keys of key %s at startup: %s"
                          (:name provider) (.getMessage e))
               :no-verdict)))))

(defn check-data-key-wraps!
  "skilj's `check_data_key_wraps` (docs/architecture.md §230), startup's
  check of one bounded context's active data keys: refused with
  `encryption_key_provider_changed` when one was wrapped by a key the key
  service doesn't know (another provider, or a key nothing records), with
  `encryption_key_material_changed` when a key answers to the right name but
  unwraps none of the newest data keys it is recorded on there, and with
  `encryption_legacy_master_key_required` when data keys from before key
  providers are stored and no legacy master key is configured, and with
  `encryption_legacy_master_key_changed` when it unwraps none of the newest
  five of them. Call
  `enc/register-known-keys!` first.

  `settled` (an atom of key names) holds the keys already checked this
  startup - verified, or with no verdict because the provider didn't answer
  - so each key costs a few unwraps once per startup, not once per bounded
  context."
  [ds ks context settled]
  (let [[providers legacy] (stored-providers ds context)
        known @(:providers ks)
        schema (db/schema-ident context)]
    (when-let [stored (first (remove #(contains? known %) providers))]
      (fail :encryption-key-provider-changed
            (str "data keys are wrapped by key provider " stored ", but " (get-in ks [:provider :name])
                 " is configured: configure the provider, and the key, that wrapped them")))
    ;; The same name doesn't prove the same key: a key file recreated at the
    ;; same path names its key alike. Only a refused ciphertext counts
    ;; against the key: a data key under a retired version says nothing
    ;; about the material, and a provider that can't answer is no verdict.
    (doseq [provider-name providers
            :when (not (contains? @settled provider-name))]
      (let [provider (get known provider-name)
            newest (db/query ds [(str "SELECT wrapped_key, master_key_version FROM " schema ".encryption_keys"
                                      " WHERE status = 'active' AND key_provider = ? AND wrapped_key IS NOT NULL"
                                      " AND unreadable_since IS NULL ORDER BY id DESC LIMIT " key-probes)
                                 provider-name])
            verdicts (reduce (fn [seen row]
                               (let [v (probe provider row)]
                                 (if (#{:read :no-verdict} v) (reduced (conj seen :settled)) (conj seen v))))
                             [] newest)]
        (cond
          (some #{:settled} verdicts) (swap! settled conj provider-name)
          (some #{:refused} verdicts)
          (fail :encryption-key-material-changed
                (str "key " provider-name " unwraps none of " context "'s newest data keys: it is not the key "
                     "that wrapped them (a key file recreated, another Vault cluster?) - restore that key")
                {:bounded-context context})
          ;; Only retired ones, or none: nothing told; another context may.
          :else nil)))
    ;; Several of the newest, not just one: a single corrupt row must not
    ;; read as the wrong key and keep every instance from starting.
    (when legacy
      (let [newest (db/query ds [(str "SELECT wrapped_key, wrap_nonce FROM " schema ".encryption_keys"
                                      " WHERE status = 'active' AND key_provider IS NULL AND wrapped_key IS NOT NULL"
                                      " AND unreadable_since IS NULL ORDER BY id DESC LIMIT " legacy-probes)])]
        (when-not (some (fn [{:keys [wrapped_key wrap_nonce]}]
                          (try (enc/unwrap-stored ks ds {:wrapped_key wrapped_key :wrap_nonce wrap_nonce} false)
                               true
                               (catch clojure.lang.ExceptionInfo e
                                 (if (= :encryption-decrypt-failed (:skilj/error (ex-data e)))
                                   false
                                   (throw (ex-info (ex-message e) (assoc (ex-data e) :bounded-context context) e))))))
                        newest)
          (fail :encryption-legacy-master-key-changed
                (str "the legacy encryption master key unwraps none of " context "'s newest data keys "
                     "from before key providers: configure the master key they were wrapped under")
                {:bounded-context context}))
        (log/infof "skilj: data keys from before key providers are stored in %s; they are rewrapped in the background"
                   context)))
    nil))

(defn data-key-problems
  "skilj's `data_key_problems`: startup's check of the stored data keys
  (`check-data-key-wraps!`), reading only, every bounded context's first
  problem rather than the start's first: `[[context ex-info] ..]`, by name."
  [ds ks]
  (enc/register-known-keys! ks ds)
  (let [settled (atom #{})]
    (into []
          (keep (fn [{:keys [name]}]
                  (try (check-data-key-wraps! ds ks name settled) nil
                       (catch clojure.lang.ExceptionInfo e [name e])
                       (catch SQLException e (when-not (missing-schema? e) (throw e))))))
          (db/query ds ["SELECT name FROM bounded_contexts ORDER BY name COLLATE \"C\""]))))

(defn check-encryption-keys!
  "skilj's `check_encryption_keys` (docs/architecture.md §230), at every
  start with a key provider: the recorded keys made known to the key
  service, then every bounded context's stored data keys checked
  (`check-data-key-wraps!`, refusing the start at the first problem), then
  the default key's version recorded in use (`adopted`). A provider that
  doesn't answer then is logged, not refused: the worker records the version
  once it answers, and writes that need a key fail until then."
  [ds ks]
  (enc/register-known-keys! ks ds)
  (let [settled (atom #{})]
    (doseq [{:keys [name]} (db/query ds ["SELECT name FROM bounded_contexts ORDER BY name COLLATE \"C\""])]
      (try (check-data-key-wraps! ds ks name settled)
           (catch SQLException e (when-not (missing-schema? e) (throw e))))))
  (try (record-key-in-use! ds (:provider ks) nil)
       (catch Exception e
         (log/error e "skilj: the key provider did not answer at startup; sensitive writes fail until it does"))))

(defn- mark-rewrapped!
  "skilj's `mark_data_keys_rewrapped`: done, when `version` is still the one
  in use and no assignment came since `epoch` was read."
  [ds provider version epoch]
  (= 1 (update-count (db/execute! ds ["UPDATE encryption_master_keys SET rewrapped_at = ?
                                       WHERE provider = ? AND version = ? AND rewrapped_at IS NULL
                                       AND assignment_epoch = ?"
                                      (ids/now) provider (int version) epoch]))))

(defn- mark-behind! [ds provider]
  (db/execute! ds ["UPDATE encryption_master_keys SET rewrapped_at = NULL WHERE provider = ?" provider]))

;; --- what the data keys are wrapped under ----------------------------------------

(def ^:private readable-since
  "A data key that still counts: not marked unreadable, or marked before the
  key's last rotation, so each rotation tries it once more."
  "(unreadable_since IS NULL OR unreadable_since < ?)")

(defn- data-keys-behind?
  "skilj's `data_keys_behind`: whether any of the context's active data keys
  that still counts is not wrapped by `provider` under `version` or later.
  False for a context deleted since it was listed."
  [ds context provider version since]
  (let [s (db/schema-ident context)]
    (try
      (:behind (db/query-one ds [(str "SELECT EXISTS (SELECT 1 FROM " s ".encryption_keys"
                                      " WHERE status = 'active' AND key_provider IS NULL AND wrapped_key IS NOT NULL"
                                      " AND " readable-since ")"
                                      " OR EXISTS (SELECT 1 FROM " s ".encryption_keys"
                                      " WHERE status = 'active' AND (key_provider < ? OR key_provider > ?)"
                                      " AND " readable-since ")"
                                      " OR EXISTS (SELECT 1 FROM " s ".encryption_keys"
                                      " WHERE status = 'active' AND key_provider = ? AND master_key_version < ?"
                                      " AND " readable-since ") AS behind")
                                 since provider provider since provider (int version) since]))
      (catch SQLException e (if (missing-schema? e) false (throw e))))))

(defn- contexts-where
  "The bounded contexts (by name) whose `encryption_keys` hold a row
  matching `where`, on `conn` in a transaction - a savepoint per context,
  so one dropped meanwhile doesn't abort the caller's transaction. Only the
  first with `first-only`."
  [^Connection conn where params first-only]
  (loop [[context & more] (map :name (db/query conn ["SELECT name FROM bounded_contexts ORDER BY name"]))
         found []]
    (if (nil? context)
      found
      (let [sp (.setSavepoint conn)
            hit (try (:e (db/query-one conn (into [(str "SELECT EXISTS (SELECT 1 FROM " (db/schema-ident context)
                                                         ".encryption_keys WHERE " where ") AS e")]
                                                  params)))
                     (catch SQLException e
                       (if (missing-schema? e) (do (.rollback conn sp) false) (throw e))))]
        (.releaseSavepoint conn sp)
        (cond
          (and hit first-only) [context]
          hit (recur more (conj found context))
          :else (recur more found))))))

(defn- below-where [provider version since]
  [(str "status = 'active' AND key_provider = ? AND master_key_version < ? AND " readable-since)
   [provider (int version) since]])

(defn- key-rows-below? [tx provider version since]
  (let [[where params] (below-where provider version since)]
    (boolean (seq (contexts-where tx where params true)))))

(defn- contexts-with-data-keys-below
  "skilj's `contexts_with_data_keys_below`: every bounded context, whatever
  key it uses now, with a data key that still counts wrapped by `provider`
  under a version below `version`."
  [ds provider version since]
  (jdbc/with-transaction [tx ds {:rollback-only true}]
    (let [[where params] (below-where provider version since)]
      (contexts-where tx where params false))))

(defn- key-in-use-on? [tx provider]
  (boolean (seq (contexts-where tx "status = 'active' AND key_provider = ?" [provider] true))))

(defn- key-in-use?
  "skilj's `key_in_use`: whether any bounded context has an active data key
  wrapped by `provider`, one marked unreadable included."
  [ds provider]
  (jdbc/with-transaction [tx ds {:rollback-only true}]
    (key-in-use-on? tx provider)))

;; --- rewrapping ---------------------------------------------------------------------

(def ^:private rewrap-batch 200)
(def ^:private stale-version-retries 5)

(def ^:private definitively-unreadable
  "Errors about one data key - corrupt, under a retired version, or wrapped
  by a key nothing records - rather than a failing provider or
  configuration, which a later run may get past."
  #{:encryption-decrypt-failed :encryption-key-version-retired :encryption-key-provider-changed})

(defn- provider-refused [provider message]
  (fail :encryption-key-provider-refused (str "key provider " provider " refused: " message)
        {:provider provider :message message}))

(defn- rewrap-still-wanted
  "skilj's `rewrap_still_wanted`: the bounded context's generation while it
  is there (with the generation `expected`, when given) and `target` is
  still the key it uses, else nil. With `lock?`, its row is taken FOR KEY
  SHARE, so its deletion waits for the batch."
  [conn ks context target expected lock?]
  (let [row (db/query-one conn [(str "SELECT generation::TEXT AS generation FROM bounded_contexts WHERE name = ?"
                                     (when lock? " FOR KEY SHARE"))
                                context])]
    (when (and row (or (nil? expected) (= expected (:generation row))))
      (let [key (:key (db/query-one conn ["SELECT key FROM encryption_key_assignments WHERE bounded_context = ?" context]))]
        (when (= target (:name (enc/provider-for ks key)))
          (:generation row))))))

(defn- unreadable-or-throw
  "A refusal of one data key: nil, logged, when no configured key can unwrap
  it; thrown, ending the run, for any other failure."
  [id ^Throwable e]
  (if (definitively-unreadable (:skilj/error (ex-data e)))
    (do (log/warnf "skilj: data key %d unreadable, marked: %s" id (ex-message e)) nil)
    (throw e)))

(defn- rewrap-rows
  "A batch of behind data keys, rewrapped by `target`: per row `[:done id
  old wrapped]`, or `[:unreadable id old]` when no configured key unwraps
  it. Throws for any other failure, ending the run. As skilj's
  `rewrap_data_keys` does it (docs/architecture.md §246): the ones `target`
  wrapped go to its `rewrap` in one batch - Vault rewraps them without the
  data keys leaving it - and the others are unwrapped in one batch per key
  that wrapped them and wrapped in one batch by `target`."
  [ds ks target rows]
  (let [{same true moving false} (group-by #(= (:name target) (:key_provider %)) rows)
        moved (when (seq moving)
                (let [pairs (mapv vector moving (enc/unwrap-stored-batch ks ds moving))
                      {refused true readable false} (group-by #(instance? Throwable (second %)) pairs)
                      _ (doseq [[{:keys [id]} e] refused] (unreadable-or-throw id e))
                      wrapped (enc/wrap-batch target (mapv second readable))]
                  (concat (map (fn [[{:keys [id wrapped_key]}] w] [:done id wrapped_key w]) readable wrapped)
                          (map (fn [[{:keys [id wrapped_key]}]] [:unreadable id wrapped_key]) refused))))
        rewrapped (when (seq same)
                    (let [results (enc/rewrap-batch target (mapv (fn [{:keys [master_key_version wrapped_key]}]
                                                                    {:version (or master_key_version 0)
                                                                     :ciphertext wrapped_key})
                                                                  same))]
                      (map (fn [{:keys [id wrapped_key]} r]
                             (if (instance? Throwable r)
                               (do (unreadable-or-throw id r) [:unreadable id wrapped_key])
                               [:done id wrapped_key r]))
                           same results)))]
    (vec (concat moved rewrapped))))

(defn rewrap!
  "skilj's `rewrap_data_keys`: every active data key of `context` not
  wrapped by `target` under `version` or later is rewrapped by it, in
  batches of 200, each its own transaction and each row updated only while
  it holds what was read. Data keys no configured key unwraps are marked
  `unreadable_since`; one marked before `since` is tried once more.
  `EncryptionDataKeysRewrapped` is recorded with the batch that leaves
  nothing behind, when the run changed anything. `retiring` names the key
  whose retirement asked for this run. Returns `{:rewrapped :unreadable}`."
  [ds ks context target version since retiring]
  (let [schema (db/schema-ident context)
        tname (:name target)
        behind-where (str "status = 'active' AND wrapped_key IS NOT NULL AND " readable-since
                          " AND (key_provider IS NULL OR key_provider <> ? OR master_key_version < ?)")
        behind-params [since tname (int version)]
        outcome (volatile! {:rewrapped 0 :unreadable 0})
        changed? #(not= {:rewrapped 0 :unreadable 0} @outcome)
        record-outcome! (fn [tx]
                          (record! tx "EncryptionDataKeysRewrapped"
                                   {"provider" tname "version" version "bounded_context" context
                                    "rewrapped" (:rewrapped @outcome) "unreadable" (:unreadable @outcome)
                                    "retiring_provider" retiring}))]
    (when-let [generation (rewrap-still-wanted ds ks context tname nil false)]
      (let [incarnation (:incarnation (db/query-one ds ["SELECT incarnation::TEXT AS incarnation FROM encryption_master_keys
                                                         WHERE provider = ?" tname]))]
        (loop [after 0, stale 0]
          (if-not (rewrap-still-wanted ds ks context tname generation false)
            (when (changed?) (jdbc/with-transaction [tx ds] (record-outcome! tx)))
            (let [rows (db/query ds (into [(str "SELECT id, wrapped_key, wrap_nonce, key_provider, master_key_version FROM "
                                                schema ".encryption_keys WHERE " behind-where " AND id > ? ORDER BY id LIMIT ?")]
                                          (concat behind-params [after rewrap-batch])))]
              (if (empty? rows)
                ;; What the last batch saw behind it was taken away meanwhile.
                (when (changed?) (jdbc/with-transaction [tx ds] (record-outcome! tx)))
                (let [last-id (:id (peek rows))
                      results (rewrap-rows ds ks target rows)
                      done (filterv #(= :done (first %)) results)
                      unreadable (filterv #(= :unreadable (first %)) results)
                      step
                      (jdbc/with-transaction [tx ds]
                        ;; The bounded context's row first, as every writer takes
                        ;; it, then the target's state row, then the data keys.
                        (if-not (rewrap-still-wanted tx ks context tname generation true)
                          (do (.rollback ^Connection tx) ::again)
                          (let [kept (or (db/query-one tx ["SELECT incarnation::TEXT AS incarnation, retired_below
                                                            FROM encryption_master_keys WHERE provider = ? FOR SHARE" tname])
                                         (provider-refused tname "the key was deleted while its data keys were being rewrapped"))]
                            (when (and incarnation (not= incarnation (:incarnation kept)))
                              (provider-refused tname "the key was deleted and created again while its data keys were being rewrapped"))
                            (if (some (fn [[_ _ _ w]] (< (:version w) (:retired_below kept))) done)
                              ;; Wrapped under a version retired meanwhile: again,
                              ;; from a fresh read.
                              (do (.rollback ^Connection tx)
                                  (when (>= (inc stale) stale-version-retries)
                                    (provider-refused tname (str "wrapped under a version below " (:retired_below kept)
                                                                 ", which is retired, " stale-version-retries " times in a row")))
                                  ::stale)
                              (do
                                (doseq [[_ id old w] done]
                                  (vswap! outcome update :rewrapped +
                                          (update-count (db/execute! tx [(str "UPDATE " schema ".encryption_keys SET wrapped_key = ?,"
                                                                              " wrap_nonce = NULL, key_provider = ?, master_key_version = ?,"
                                                                              " unreadable_since = NULL"
                                                                              " WHERE id = ? AND status = 'active' AND wrapped_key = ?")
                                                                         (:ciphertext w) tname (int (:version w)) id old]))))
                                (let [now (ids/now)]
                                  (doseq [[_ id old] unreadable]
                                    (vswap! outcome update :unreadable +
                                            (update-count (db/execute! tx [(str "UPDATE " schema ".encryption_keys SET unreadable_since = ?"
                                                                                " WHERE id = ? AND status = 'active' AND wrapped_key = ?")
                                                                           now id old])))))
                                (let [more (:more (db/query-one tx (into [(str "SELECT EXISTS (SELECT 1 FROM " schema
                                                                               ".encryption_keys WHERE " behind-where
                                                                               " AND id > ?) AS more")]
                                                                         (conj behind-params last-id))))]
                                  (when (and (not more) (changed?)) (record-outcome! tx))
                                  (if more ::more ::finished)))))))]
                  (case step
                    ::again (recur after stale)
                    ::stale (recur after (inc stale))
                    ::more (recur last-id 0)
                    ::finished nil))))))))
    @outcome))

(defn- close-holding-lock!
  "Ends a session whose advisory lock couldn't be released, so the pool
  never hands it out still holding it."
  [^Connection conn]
  (try (.abort conn (reify java.util.concurrent.Executor (execute [_ r] (.run ^Runnable r))))
       (catch Exception _ nil))
  (try (.close conn) (catch Exception _ nil)))

(defn rewrap-once!
  "skilj's `rewrap_data_keys_once`: `rewrap!` by one instance at a time for
  the same key and bounded context, under the session advisory lock skilj
  takes (`skilj_rewrap:<target>:<context>`). nil when another holds it."
  [ds ks context target version since retiring]
  (let [lock-name (str "skilj_rewrap:" (:name target) ":" context)
        ^Connection conn (.getConnection ^javax.sql.DataSource ds)
        held (try (:held (db/query-one conn ["SELECT pg_try_advisory_lock(hashtext(?)) AS held" lock-name]))
                  (catch Exception e (close-holding-lock! conn) (throw e)))]
    (if-not held
      (do (.close conn) nil)
      (try
        (rewrap! ds ks context target version since retiring)
        (finally
          (if (try (db/query-one conn ["SELECT pg_advisory_unlock(hashtext(?)) AS u" lock-name]) true
                   (catch Exception _ false))
            (.close conn)
            (close-holding-lock! conn)))))))

;; --- retirement and deletion ----------------------------------------------------------

(defn- retire-versions!
  "skilj's `retire_master_key_versions`: every version of `provider`'s key
  below `version` retired at the provider, with `EncryptionMasterKeyRetired`,
  under the key's lock - unless they already are, or a data key that still
  counts, in any bounded context, is wrapped by it under an older version.
  Returns whether it retired."
  [ds ks provider version]
  (let [pname (:name provider)
        retired (jdbc/with-transaction [tx ds]
                  (lock-key! tx pname)
                  (let [st (locked-state tx pname)]
                    (cond
                      (or (nil? st) (not= version (:version st)) (>= (:retired_below st) version)) false
                      (key-rows-below? tx pname version (odt (:rotated_at st)))
                      (do (log/infof "skilj: retirement of %s below %d postponed: data keys are still wrapped under an older version"
                                     pname version)
                          false)
                      :else
                      (do ((:retire-below provider) version)
                          (db/execute! tx ["UPDATE encryption_master_keys SET retired_below = ? WHERE provider = ?"
                                           (int version) pname])
                          (record! tx "EncryptionMasterKeyRetired" {"provider" pname "below_version" version})
                          true))))]
    (when retired (enc/clear-cache! ks))
    retired))

(defn- schedule-deletion!
  "skilj's `schedule_key_deletion`: when an unused bounded-context key is
  deleted, if not set yet, and only while no bounded context is assigned it."
  [ds provider ^Instant at]
  (jdbc/with-transaction [tx ds]
    (lock-key! tx provider)
    (db/execute! tx ["UPDATE encryption_master_keys SET delete_after = ?
                      WHERE provider = ? AND key IS NOT NULL AND delete_after IS NULL
                      AND NOT EXISTS (SELECT 1 FROM encryption_key_assignments WHERE provider = ?)"
                     (OffsetDateTime/ofInstant at ZoneOffset/UTC) provider provider])))

(defn- delete-unused!
  "skilj's `delete_unused_key`: an unused bounded-context key whose deletion
  is due, deleted at the provider when skilj created it and its state row
  either way (`EncryptionKeyDeleted`) - under the key's lock, while no
  context is assigned it and no data key is wrapped by it. Returns whether
  it did."
  [ds ks provider]
  (let [pname (:name provider)
        deleted (jdbc/with-transaction [tx ds]
                  (lock-key! tx pname)
                  (let [st (locked-state tx pname)
                        assigned (some? (db/query-one tx ["SELECT 1 FROM encryption_key_assignments WHERE provider = ?" pname]))
                        due (when-let [^Instant at (some-> st :delete_after db/->instant)] (not (.isAfter at (Instant/now))))]
                    (cond
                      (or (nil? st) (nil? (:key st)) assigned (not due)) false
                      (key-in-use-on? tx pname)
                      (do (db/execute! tx ["UPDATE encryption_master_keys SET delete_after = NULL WHERE provider = ?" pname])
                          false)
                      :else
                      (do (when (:created_by_skilj st) ((:delete provider)))
                          (db/execute! tx ["DELETE FROM encryption_master_keys WHERE provider = ?" pname])
                          (record! tx "EncryptionKeyDeleted" {"provider" pname "deleted_at_provider" (boolean (:created_by_skilj st))})
                          true))))]
    (when deleted (enc/clear-cache! ks))
    deleted))

(defn- retire-unused-key!
  "One unused bounded-context key's way out: once no data key is wrapped by
  it, its deletion is scheduled `:retire-after` ahead; once due, deleted."
  [ds ks rotation {:keys [provider key delete_after]}]
  (when-not (key-in-use? ds provider)
    (if (nil? delete_after)
      (schedule-deletion! ds provider (plus-capped (Instant/now) (:retire-after rotation)))
      (when (delete-unused! ds ks (enc/provider-for ks key))
        (log/infof "skilj: unused bounded-context key %s deleted" provider)))))

;; --- the check ----------------------------------------------------------------------

(defn- key-lifecycle!
  "skilj's `key_lifecycle`, one key for the bounded contexts using it:
  1. a provider version past the recorded one is recorded;
  2. a scheduled rotation that is due is made (keys skilj manages only);
  3. while the rewrap is pending, every context with a data key behind is
     rewrapped, and once none is, the rewrap is marked done;
  4. once the grace after it has passed (at once for a rotation asked to
     retire immediately) and nothing is behind again, data keys contexts
     left under this key are tried once more towards their own key, and
     the versions below are retired at the provider."
  [ds ks provider key contexts epoch rotation]
  (let [pname (:name provider)]
    (record-key-in-use! ds provider key)
    ;; A key a superadmin brought is theirs to rotate and retire: skilj
    ;; follows its rotations and rewraps, nothing more.
    (let [st (state ds pname)
          managed (if st (or (nil? (:key st)) (boolean (:created_by_skilj st))) (nil? key))]
      (when (and managed (:every rotation))
        (when-let [v (rotate-inner! ds provider key {:rotate "scheduled" :due (:every rotation)})]
          (log/infof "skilj: encryption master key %s rotated on schedule to version %d" pname v)))
      (when-let [st (state ds pname)]
        (let [version (:version st)
              since (odt (:rotated_at st))
              behind? #(data-keys-behind? ds % pname version since)]
          (if-not (:rewrapped_at st)
            (let [still-behind
                  (reduce (fn [still context]
                            (if-not (behind? context)
                              still
                              (if-let [{:keys [rewrapped unreadable]} (rewrap-once! ds ks context provider version since nil)]
                                (do (log/infof "skilj: %s: %d data keys rewrapped under %s version %d (%d unreadable)"
                                               context rewrapped pname version unreadable)
                                    (or (behind? context) still))
                                ;; Another instance is rewrapping it.
                                true)))
                          false contexts)]
              ;; Without an epoch read before the assignments this check can't
              ;; tell; the next one marks it.
              (when (and epoch (not still-behind) (mark-rewrapped! ds pname version epoch))
                (log/infof "skilj: every data key is wrapped under %s version %d" pname version)))
            (when (and managed (< (:retired_below st) version))
              (let [grace (if (:retire_immediately st) Duration/ZERO (:retire-after rotation))
                    due (plus-capped (db/->instant (:rewrapped_at st)) grace)]
                (when-not (or (= due latest-instant) (.isAfter due (Instant/now)))
                  ;; A data key wrapped under an older version while the rewrap
                  ;; ran is caught here: rewrap again before retiring.
                  (if (some behind? contexts)
                    (mark-behind! ds pname)
                    (do
                      ;; Data keys a context that moved to another key left
                      ;; behind under this one, tried once more towards its key
                      ;; (docs/architecture.md §247).
                      (doseq [context (contexts-with-data-keys-below ds pname version since)]
                        (let [its-key (:key (db/query-one ds ["SELECT key FROM encryption_key_assignments
                                                               WHERE bounded_context = ?" context]))
                              target (enc/provider-for ks its-key)]
                          (when-let [target-state (state ds (:name target))]
                            (let [a (db/->instant (:rotated_at st))
                                  b (db/->instant (:rotated_at target-state))
                                  since (odt (if (pos? (compare a b)) a b))]
                              (when-let [{:keys [rewrapped unreadable]}
                                         (rewrap-once! ds ks context target (:version target-state) since pname)]
                                (log/infof "skilj: %s: data keys left under %s, about to retire, tried once more towards %s: %d rewrapped, %d unreadable"
                                           context pname (:name target) rewrapped unreadable))))))
                      (when (retire-versions! ds ks provider version)
                        (log/infof "skilj: encryption master key %s versions below %d retired at the provider"
                                   pname version)))))))))))))

(defn tick!
  "skilj's `master_key_tick`: one check of every master key's lifecycle.
  The keys in use are the default key, for every bounded context without a
  key of its own, and each key bounded contexts were given; one failing
  doesn't hold up the others. Then every bounded-context key nothing uses
  any more is on its way out."
  [ds ks rotation]
  (enc/register-known-keys! ks ds)
  ;; Each key's assignment epoch, read before the contexts and their
  ;; assignments: a rewrap is marked done only if no assignment came after.
  (let [epochs (into {} (map (juxt :provider :assignment_epoch)) (states ds))
        existing (sort (map :name (db/query ds ["SELECT name FROM bounded_contexts"])))
        assignments (into {} (map (juxt :bounded_context :key))
                          (db/query ds ["SELECT bounded_context, key FROM encryption_key_assignments"]))
        by-key (reduce (fn [m c] (update m (get assignments c) (fnil conj []) c)) {nil []} existing)
        ordered (sort-by key (fn [a b] (cond (nil? a) (if (nil? b) 0 -1) (nil? b) 1 :else (compare a b))) by-key)]
    (doseq [[key contexts] ordered]
      (let [provider (enc/provider-for ks key)]
        (try (key-lifecycle! ds ks provider key contexts (get epochs (:name provider)) rotation)
             (catch Exception e
               (log/warnf e "skilj: master key lifecycle check of %s failed; retrying" (:name provider))))))
    (let [in-use (into #{} (map #(:name (enc/provider-for ks %))) (keys by-key))]
      (doseq [st (states ds)
              :when (and (:key st) (not (in-use (:provider st))))]
        (try (retire-unused-key! ds ks rotation st)
             (catch Exception e
               (log/warnf e "skilj: unused key %s not deleted yet; retrying" (:provider st))))))))

(defn assign!
  "skilj's `assign_encryption_key`: the bounded context's data keys are
  wrapped by `key` (nil: the default key) from now on, the key created at
  its provider first when `create`. Returns the key's state row."
  [ds ks context key create actor-role-id]
  (let [generation (enc/generation ds context)
        provider (enc/provider-for ks key)
        default-name (get-in ks [:provider :name])]
    (when (and key (= (:name provider) default-name))
      (fail :encryption-key-provider-refused
            (str "key provider " (:name provider) " refused: that is the default key; assign no key to use it")
            {:provider (:name provider) :message "that is the default key; assign no key to use it"}))
    (let [created (boolean (and create key ((:create provider))))
          {:keys [latest min-decryption]} ((:versions provider))
          parent-current
          (jdbc/with-transaction [tx ds]
            (let [now-generation (try (enc/lock-generation! tx context generation) true
                                      (catch clojure.lang.ExceptionInfo _ false))]
              (when (and (not now-generation) (not created)) (row-not-found))
              (lock-key! tx (:name provider))
              (when-not (db/query-one tx ["SELECT 1 FROM encryption_master_keys WHERE provider = ? FOR UPDATE" (:name provider)])
                (db/execute! tx ["INSERT INTO encryption_master_keys (provider, key, version, rotated_at, retire_immediately,
                                  rewrapped_at, retired_below, created_by_skilj) VALUES (?, ?, ?, ?, false, NULL, ?, ?)"
                                 (:name provider) key latest (ids/now) min-decryption created])
                (record! tx "EncryptionMasterKeyRotated"
                         {"provider" (:name provider) "version" latest "previous_version" nil "reason" "adopted"
                          "retire_immediately" false "actor_role_id" actor-role-id}))
              (if-not now-generation
                (do (db/execute! tx ["UPDATE encryption_master_keys SET created_by_skilj = true WHERE provider = ?" (:name provider)])
                    false)
                (let [previous (or (:provider (db/query-one tx ["SELECT provider FROM encryption_key_assignments
                                                                 WHERE bounded_context = ? FOR UPDATE" context]))
                                   default-name)]
                  (if key
                    (db/execute! tx ["INSERT INTO encryption_key_assignments (bounded_context, key, provider, assigned_at)
                                      VALUES (?, ?, ?, ?) ON CONFLICT (bounded_context) DO UPDATE SET key = EXCLUDED.key,
                                      provider = EXCLUDED.provider, assigned_at = EXCLUDED.assigned_at"
                                     context key (:name provider) (ids/now)])
                    (db/execute! tx ["DELETE FROM encryption_key_assignments WHERE bounded_context = ?" context]))
                  (db/execute! tx ["UPDATE encryption_master_keys SET rewrapped_at = NULL, delete_after = NULL,
                                    created_by_skilj = created_by_skilj OR ?, assignment_epoch = assignment_epoch + 1
                                    WHERE provider = ?" created (:name provider)])
                  (record! tx "EncryptionKeyAssigned"
                           {"provider" (:name provider) "bounded_context" context "previous_provider" previous
                            "created" created "actor_role_id" actor-role-id})
                  true))))]
      (when-not parent-current (row-not-found))
      (or (state ds (:name provider)) (row-not-found)))))
