(ns skilj.erasure
  "Forgetting a subject - skilj's ForgetSubject with everything skilj-graphql's
  `forgetSubject` does around it: before the data key goes, the subject's
  unencrypted copies are erased - parked deliveries naming it are deleted,
  pending deadlines and command proposals naming it are marked forgotten,
  blobs encrypted for it stop being served - and once it is destroyed,
  parked deliveries are swept again. Blind tags erased with their subject
  are skilj's to rewrite; while the bounded context has any for the
  subject's key, skilj-clj refuses (`unsupported`)."
  (:require [clojure.string :as str]
            [next.jdbc :as jdbc]
            [skilj.db :as db]
            [skilj.encryption :as enc]
            [skilj.json :as json]
            [skilj.query :as q]
            [skilj.tokens :as tokens]))

(defn- json-list [s] (or (some-> s json/read-str) []))

(defn mentions?
  "skilj's `json_mentions`: whether any scalar leaf of `v` (parsed JSON) is
  the value as text."
  [v value]
  (cond
    (map? v) (boolean (some #(mentions? % value) (vals v)))
    (sequential? v) (boolean (some #(mentions? % value) v))
    (nil? v) false
    :else (= value (q/scalar->string v))))

(defn- field-value [payload field]
  (let [[outer inner] (str/split field #"\." 2)]
    (if inner
      (let [o (get payload outer)] (when (map? o) (get o inner)))
      (when (map? payload) (get payload outer)))))

(defn- protected-subjects
  "skilj's `protected_subjects`: the subjects the payload's sensitive and
  subject-encrypted blob fields name."
  [{:keys [sensitive blobs]} payload]
  (distinct
   (concat (keep (fn [{:strs [subject_key subject_field]}]
                   (some->> (field-value payload subject_field) q/scalar->string (vector subject_key)))
                 sensitive)
           (keep (fn [{:strs [subject_key subject_field]}]
                   (when (and subject_key subject_field)
                     (some->> (field-value payload subject_field) q/scalar->string (vector subject_key))))
                 blobs))))

(defn- subject-blobs? [blobs] (boolean (some #(get % "subject_key") blobs)))

(defn- type-rules
  "A type row's protection rules."
  [ds context table name]
  (when-let [r (and context name
                    (db/query-one ds [(str "SELECT sensitive_fields::text AS s, private_fields::text AS p,"
                                           " blob_fields::text AS b FROM " (db/schema-ident context) "." table
                                           " WHERE name = ?") name]))]
    {:sensitive (json-list (:s r)) :private (json-list (:p r)) :blobs (json-list (:b r))}))

(defn delivery-rules
  "skilj's `parked_delivery_payload_rules`: the rules of the type the
  delivery would create, through its token or its target."
  [ds {:keys [kind access_token_id target_bounded_context target_command_type]}]
  (case kind
    ("cross_context_route" "deadline") (type-rules ds target_bounded_context "command_types" target_command_type)
    "external_event" (when-let [t (some->> access_token_id (tokens/token ds))]
                       (when (= :external-event (:kind t))
                         (type-rules ds (:bounded-context t) "event_types" (:event-type t))))
    "command_trigger" (when-let [t (some->> access_token_id (tokens/token ds))]
                        (when (= :command (:kind t))
                          (type-rules ds (:bounded-context t) "command_types" (:command-type t))))
    nil))

(defn protects-source? [{:keys [sensitive private blobs]}]
  (or (seq sensitive) (seq private) (subject-blobs? blobs)))

(defn references-subject?
  "skilj's `parked_delivery_references_subject`."
  [ds delivery rules subject-key subject-value]
  (let [request (json/read-str (str (:request_json delivery)))
        source (when (= "external_event" (:kind delivery)) (get request "sourceContent"))]
    (or (and (or (nil? rules) (protects-source? rules))
             (some? source) (not= "[redacted]" source)
             (or (mentions? source subject-value)
                 (and (string? source)
                      (let [parsed (try (json/read-str source) (catch Exception _ ::invalid))]
                        (and (not= ::invalid parsed) (mentions? parsed subject-value))))))
        (let [payload (if (#{"cross_context_route" "deadline"} (:kind delivery)) request (get request "payload"))]
          (if (and rules (some? payload))
            (let [protected? (or (seq (:sensitive rules)) (subject-blobs? (:blobs rules)))]
              (if-not (map? payload)
                (boolean (and protected? (mentions? request subject-value)))
                (let [subjects (protected-subjects rules payload)]
                  (cond
                    (some #(= [subject-key subject-value] %) subjects) true
                    (and (empty? subjects) protected?) (mentions? request subject-value)
                    :else false))))
            (mentions? request subject-value))))))

(defn delete-parked-deliveries!
  "Deletes the bounded context's parked deliveries that reference the
  subject - skilj's `delete_parked_deliveries_for_subject`. Returns how many."
  [ds context subject-key subject-value]
  (let [s (db/schema-ident context)
        cache (atom {})
        rules (fn [k d] (if (contains? @cache k) (get @cache k) (get (swap! cache assoc k (delivery-rules ds d)) k)))]
    (loop [after "" deleted 0]
      (let [page (db/query ds [(str "SELECT id, kind, access_token_id, target_bounded_context, target_command_type,"
                                    " request_json::text AS request_json FROM " s ".parked_deliveries"
                                    " WHERE id > ? ORDER BY id LIMIT 1000") after])]
        (if (empty? page)
          deleted
          (recur (:id (peek page))
                 (+ deleted
                    (count (filter (fn [d]
                                     (and (references-subject?
                                           ds d (rules [(:kind d) (:access_token_id d) (:target_bounded_context d)
                                                        (:target_command_type d)] d)
                                           subject-key subject-value)
                                          (pos? (:next.jdbc/update-count
                                                 (first (db/execute! ds [(str "DELETE FROM " s ".parked_deliveries WHERE id = ?")
                                                                         (:id d)]))))))
                                   page)))))))))

(defn- names-subject?
  "Whether a stored payload names the subject: through its type's sensitive
  fields when it has them, else by any mention."
  [sensitive payload-text subject-key subject-value]
  (let [parsed (try (json/read-str payload-text) (catch Exception _ ::invalid))]
    (cond
      (= ::invalid parsed) (str/includes? payload-text subject-value)
      (some? sensitive) (boolean (some #(= [subject-key subject-value] %)
                                       (enc/subjects (enc/sensitive-fields (json/write-str sensitive)) parsed)))
      :else (mentions? parsed subject-value))))

(defn- command-sensitive-fields [ds context name]
  (some-> (db/query-one ds [(str "SELECT sensitive_fields::text AS s FROM " (db/schema-ident context)
                                 ".command_types WHERE name = ?") name])
          :s json-list))

(defn forget-in-deadlines!
  "Every bounded context's deadlines targeting `context` that name the
  subject: pending ones are forgotten, resolved ones lose their payload -
  skilj's `forget_subject_in_deadlines`."
  [ds context subject-key subject-value now]
  (let [fields (memoize #(command-sensitive-fields ds context %))]
    (doseq [{holder :name} (db/query ds ["SELECT name FROM bounded_contexts ORDER BY name"])]
      (let [s (db/schema-ident holder)]
        (try
          (loop [after ""]
            (let [rows (db/query ds [(str "SELECT id, target_command_type, payload, status FROM " s ".deadlines"
                                          " WHERE target_bounded_context = ? AND id > ?"
                                          " AND (status = 'pending' OR (status <> 'firing' AND payload <> '{}'))"
                                          " ORDER BY id LIMIT 1000") context after])]
              (doseq [{:keys [id target_command_type payload status]} rows]
                (when (names-subject? (fields target_command_type) payload subject-key subject-value)
                  (if (= "pending" status)
                    (db/execute! ds [(str "UPDATE " s ".deadlines SET status = 'forgotten', payload = '{}', resolved_at = ?"
                                          " WHERE id = ? AND status = 'pending'") now id])
                    (db/execute! ds [(str "UPDATE " s ".deadlines SET payload = '{}'"
                                          " WHERE id = ? AND status NOT IN ('pending', 'firing')") id]))))
              (when (= 1000 (count rows)) (recur (:id (peek rows))))))
          (catch Exception e
            ;; Deleted since the listing: its deadlines went with it.
            (when (db/query-one ds ["SELECT 1 FROM bounded_contexts WHERE name = ?" holder])
              (throw e))))))))

(defn forget-in-proposals!
  "Pending command proposals naming the subject are forgotten - skilj's
  `forget_subject_in_command_proposals`."
  [ds context subject-key subject-value now]
  (let [s (db/schema-ident context)
        fields (memoize #(command-sensitive-fields ds context %))]
    (loop [after ""]
      (let [rows (db/query ds [(str "SELECT id, command_type_name, payload FROM " s ".command_proposals"
                                    " WHERE status = 'pending' AND id > ? ORDER BY id LIMIT 1000") after])]
        (doseq [{:keys [id command_type_name payload]} rows]
          (when (names-subject? (fields command_type_name) payload subject-key subject-value)
            (db/execute! ds [(str "UPDATE " s ".command_proposals SET status = 'forgotten', decided_at = ?"
                                  " WHERE id = ? AND status = 'pending'") now id])))
        (when (= 1000 (count rows)) (recur (:id (peek rows))))))))

(defn forget!
  "Forgets the subject in the bounded context. Throws `:no-encryption-key`
  when it has no active key, `:subject-key-reserved` for the secrets'
  namespace. Returns the destroyed key's row."
  [ds context subject-key subject-value]
  (let [s (db/schema-ident context)]
    (when-not (db/query-one ds [(str "SELECT 1 FROM " s ".encryption_keys WHERE subject_key = ? AND subject_value = ?"
                                     " AND status = 'active'") subject-key subject-value])
      (throw (ex-info (str "no active encryption key for " subject-key "/" subject-value)
                      {:skilj/error :no-encryption-key :subject-key subject-key :subject-value subject-value})))
    (when (= enc/reserved-subject-key subject-key)
      (throw (ex-info "reserved" {:skilj/error :subject-key-reserved})))
    (when (db/query-one ds [(str "SELECT 1 FROM " s ".blind_tags WHERE erasure->>'kind' = 'with_subject'"
                                 " AND erasure->>'subject_key' = ?") subject-key])
      (throw (ex-info (str "bounded context " context " has blind tags erased with " subject-key
                           " subjects, which skilj-clj can't rewrite; forget this subject through skilj (Rust)")
                      {:skilj/error :unsupported})))
    (let [now (java.time.OffsetDateTime/now java.time.ZoneOffset/UTC)]
      (delete-parked-deliveries! ds context subject-key subject-value)
      (forget-in-deadlines! ds context subject-key subject-value now)
      (forget-in-proposals! ds context subject-key subject-value now)
      (db/execute! ds [(str "UPDATE " s ".blobs SET state = 'deleted', deleted_at = ?"
                            " WHERE subject_key = ? AND subject_value = ? AND state <> 'deleted'")
                       now subject-key subject-value])
      (jdbc/with-transaction [tx ds]
        (db/execute! tx [(str "UPDATE " s ".encryption_keys SET status = 'destroyed', destroyed_at = ?,"
                              " wrapped_key = NULL, wrap_nonce = NULL"
                              " WHERE subject_key = ? AND subject_value = ? AND status = 'active'")
                         now subject-key subject-value]))
      ;; Deliveries parked meanwhile, under the key's last moments.
      (try (delete-parked-deliveries! ds context subject-key subject-value) (catch Exception _ nil))
      (db/query-one ds [(str "SELECT subject_key, subject_value, status, created_at, destroyed_at FROM " s
                             ".encryption_keys WHERE subject_key = ? AND subject_value = ? AND status = 'destroyed'"
                             " ORDER BY destroyed_at DESC LIMIT 1")
                        subject-key subject-value]))))
