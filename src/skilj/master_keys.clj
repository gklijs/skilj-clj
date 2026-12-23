(ns skilj.master-keys
  "Master key administration, as skilj's `rotate_master_key` and
  `assign_encryption_key` do it: a rotation adds a version to the key at its
  provider and records it in `encryption_master_keys` and the admin
  context's trail (`EncryptionMasterKeyRotated`); an assignment gives a
  bounded context its own key (`EncryptionKeyAssigned`). New data keys are
  wrapped under the key's latest version from then on; older ones stay
  readable under the versions they were wrapped with.

  Rewrapping older data keys, retiring old versions and deleting unused keys
  are skilj's background lifecycle: a skilj (Rust) instance on the same
  database does them. skilj-clj never destroys key material."
  (:require [next.jdbc :as jdbc]
            [skilj.db :as db]
            [skilj.encryption :as enc]
            [skilj.events :as events]
            [skilj.ids :as ids]
            [skilj.json :as json]))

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

(defn rotate!
  "skilj's `rotate_master_key` (a requested rotation) of `provider` (key name
  `key`, nil for the default), or `rotate_master_key_for_bounded_context`
  when `:bounded-context` is given. Returns the new version."
  [ds provider key {:keys [retire-immediately actor-role-id bounded-context]}]
  (jdbc/with-transaction [tx ds]
    (lock-key! tx (:name provider))
    (let [current (db/query-one tx ["SELECT * FROM encryption_master_keys WHERE provider = ? FOR UPDATE" (:name provider)])]
      (when bounded-context
        (when (not= key (context-key tx bounded-context)) (row-not-found)))
      (when (and key (nil? current)) (row-not-found))
      (let [version ((:rotate provider))
            retired-below (if current (:retired_below current) (:min-decryption ((:versions provider))))]
        (db/execute! tx ["INSERT INTO encryption_master_keys (provider, key, version, rotated_at, retire_immediately,
                          rewrapped_at, retired_below) VALUES (?, ?, ?, ?, ?, NULL, ?)
                          ON CONFLICT (provider) DO UPDATE SET version = EXCLUDED.version,
                          rotated_at = EXCLUDED.rotated_at, retire_immediately = EXCLUDED.retire_immediately,
                          rewrapped_at = NULL"
                         (:name provider) key version (ids/now) (boolean retire-immediately) retired-below])
        (record! tx "EncryptionMasterKeyRotated"
                 {"provider" (:name provider) "version" version "previous_version" (:version current)
                  "reason" "requested" "retire_immediately" (boolean retire-immediately) "actor_role_id" actor-role-id})
        version))))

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
