(ns skilj.approvals
  "Command approval (docs/architecture.md §221): a command of a type with an
  approval policy isn't decided when it is submitted. It is stored as a
  pending `CommandProposal` - its payload encrypted like a command's - and
  decided only once an admin approves it, or rejected or left to expire.
  skilj's `route_approval_submission`, `claim_command_proposal`,
  `approve_command_proposal`, `reject_command_proposal` and
  `expire_command_proposals`, on the same tables, so either runtime may
  propose and either may decide."
  (:require [skilj.blobs :as blobs]
            [clojure.tools.logging :as log]
            [next.jdbc :as jdbc]
            [skilj.db :as db]
            [skilj.encryption :as enc]
            [skilj.ids :as ids]
            [skilj.json :as json]
            [skilj.payload-limits :as pl])
  (:import (java.time Duration OffsetDateTime ZoneOffset)))

(defn- fail [error msg & [data]] (throw (ex-info msg (merge {:skilj/error error} data))))

(def ^:private open-key "status IN ('pending', 'approving') AND idempotency_key IS NOT NULL")

(def ^:private columns
  "id, command_type_name, payload, metadata_version, metadata_client_id, metadata_created_at,
   metadata_correlation_id, metadata_causation_id, status, idempotency_key, created_at, expires_at,
   decided_at, decided_by_role_id, rejection_reason, rejection_kind, command_external_id")

(def max-deadline-seconds
  "skilj's `MAX_APPROVAL_DEADLINE_SECONDS`, which the policies table's CHECK
  enforces too."
  100000000000)

(defn deadline-in-range?
  "skilj's `CommandApprovalPolicy::deadline_in_range`: none, or a positive
  number of seconds up to `max-deadline-seconds`."
  [seconds]
  (or (nil? seconds) (and (pos? seconds) (<= seconds max-deadline-seconds))))

(def ^:private latest-expiry-epoch-second
  "skilj stamps `expires_at` with jiff, whose latest instant is at this unix
  second; a later one is `invalid_approval_policy` there."
  253402207200)

(defn policy
  "The command type's approval policy row, or nil."
  [connectable context command-type]
  (db/query-one connectable [(str "SELECT approver_role, deadline_seconds, allow_self_approval FROM "
                                  (db/schema-ident context) ".command_approval_policies WHERE command_type_name = ?")
                             command-type]))

(defn- routing
  "skilj's `approval_routing`: the policy, and for the key an open proposal
  of the same type and client or, under a policy, a retained acceptance."
  [connectable context command-type client-id key]
  (let [s (db/schema-ident context)
        p (policy connectable context command-type)]
    {:policy p
     :proposal-id (when key
                    (:id (db/query-one connectable [(str "SELECT id FROM " s ".command_proposals WHERE command_type_name = ?"
                                                         " AND metadata_client_id = ? AND idempotency_key = ? AND " open-key)
                                                    command-type client-id key])))
     :sequences (when (and key p)
                  (some-> (db/query-one connectable [(str "SELECT triggered_event_sequences FROM " s ".idempotency_keys"
                                                          " WHERE command_type_name = ? AND client_id = ? AND idempotency_key = ?")
                                                     command-type client-id key])
                          :triggered_event_sequences (#(.getArray ^java.sql.Array %)) vec))}))

(defn- resolved [{:keys [policy proposal-id sequences]}]
  (cond
    proposal-id {:outcome :pending-approval :proposal-id proposal-id}
    sequences {:outcome :deduplicated :sequences sequences}
    (nil? policy) {:outcome :ordinary}))

(defn- now-odt ^OffsetDateTime [] (ids/now))

(defn- write-proposal!
  "skilj's `write_proposal`: the proposal stored, or the answer an open one
  or a retained acceptance under the same key gives; `{:outcome :refresh}`
  when the policy or the type changed meanwhile."
  [ds context {:keys [ct command-type client-id payload-json correlation-id causation-id idempotency-key
                      key-service payload-limits]}]
  (let [s (db/schema-ident context)
        fields (enc/sensitive-fields (:sensitive_fields ct))
        generation (when (seq fields) (enc/generation ds context))
        stored (if (empty? fields)
                 payload-json
                 (let [parsed (json/read-str payload-json)
                       keys (enc/resolve-keys! key-service ds context fields parsed)]
                   (json/write-str (:payload (enc/protect fields parsed keys)))))
        now (now-odt)]
    (pl/check! (pl/for-context (or payload-limits (pl/base {})) ds context) context :command command-type stored)
    (jdbc/with-transaction [tx ds {:isolation :read-committed}]
      (when generation (enc/lock-generation! tx context generation))
      (let [p (db/query-one tx [(str "SELECT deadline_seconds FROM " s ".command_approval_policies"
                                     " WHERE command_type_name = ? FOR SHARE") command-type])
            ;; The check, the proposal and its pins in one transaction: a
            ;; proposal that exists can be approved as far as its blobs go.
            ;; Held first, so two proposals of one blob queue (§239).
            claims (blobs/claims (blobs/fields-of (:blob_fields ct)) stored)
            blob-ids (mapv #(get-in % [:reference "$blob"]) claims)
            _ (when p
                (blobs/hold! tx context blob-ids now)
                (blobs/check-claims! tx context claims))
            mappings (:tag_mappings (db/query-one tx [(str "SELECT tag_mappings::text AS tag_mappings FROM " s
                                                           ".command_types WHERE name = ? FOR SHARE") command-type]))]
        (if (or (nil? p) (nil? mappings))
          (do (.rollback ^java.sql.Connection tx) {:outcome :refresh})
          (let [id (ids/token-id)
                expires (when-let [d (:deadline_seconds p)]
                          ;; A deadline stored before skilj bounded it.
                          (when (< latest-expiry-epoch-second (+ (.toEpochSecond now) (long d)))
                            (fail :invalid-approval-policy
                                  "an approval policy's deadline must be a positive, in-range number of seconds"))
                          (.plusSeconds now (long d)))
                inserted (db/query-one tx [(str "INSERT INTO " s ".command_proposals (id, command_type_name, payload,"
                                                " metadata_version, metadata_client_id, metadata_created_at,"
                                                " metadata_correlation_id, metadata_causation_id, status, idempotency_key,"
                                                " created_at, expires_at, tags) VALUES (?,?,?,1,?,?,?,?,'pending',?,?,?,"
                                                s ".extract_plain_tags(?::jsonb, ?))"
                                                " ON CONFLICT (command_type_name, metadata_client_id, idempotency_key)"
                                                " WHERE " open-key " DO NOTHING RETURNING id")
                                           id command-type stored client-id now correlation-id causation-id
                                           idempotency-key now expires mappings stored])]
            (if inserted
              (if-let [sequences (and idempotency-key
                                      (some-> (db/query-one tx [(str "SELECT triggered_event_sequences FROM " s
                                                                     ".idempotency_keys WHERE command_type_name = ?"
                                                                     " AND client_id = ? AND idempotency_key = ?")
                                                                command-type client-id idempotency-key])
                                              :triggered_event_sequences (#(.getArray ^java.sql.Array %)) vec))]
                (do (.rollback ^java.sql.Connection tx) {:outcome :deduplicated :sequences sequences})
                (do (blobs/pin! tx context "command_proposal" id blob-ids)
                    {:outcome :pending-approval :proposal-id id}))
              (if-let [existing (db/query-one tx [(str "SELECT id FROM " s ".command_proposals WHERE command_type_name = ?"
                                                       " AND metadata_client_id = ? AND idempotency_key = ? AND " open-key)
                                                  command-type client-id idempotency-key])]
                {:outcome :pending-approval :proposal-id (:id existing)}
                (do (.rollback ^java.sql.Connection tx) {:outcome :refresh})))))))))

(defn route!
  "skilj's `route_approval_submission`: `{:outcome :ordinary}` for a type
  without a policy (and no open proposal under the key), else the proposal
  stored or found (`{:outcome :pending-approval :proposal-id ..}`) or a
  retained acceptance (`{:outcome :deduplicated :sequences ..}`).
  `submission`: `:ct` (the stored type row), `:command-type`, `:client-id`,
  `:payload-json`, `:correlation-id`, `:causation-id`, `:idempotency-key`,
  `:key-service`, `:payload-limits`."
  [ds context {:keys [command-type client-id idempotency-key] :as submission}]
  (loop [attempt 0 r (routing ds context command-type client-id idempotency-key)]
    (if-let [answer (resolved r)]
      answer
      (if (>= attempt 4)
        (throw (RuntimeException. "the approval policy or proposal changed repeatedly during submission; retry"))
        (let [w (write-proposal! ds context submission)]
          (if (= :refresh (:outcome w))
            (recur (inc attempt) (routing ds context command-type client-id idempotency-key))
            w))))))

;; --- reading ------------------------------------------------------------------------

(defn expire!
  "skilj's `expire_command_proposals`."
  [ds context now]
  (db/execute! ds [(str "UPDATE " (db/schema-ident context) ".command_proposals SET status = 'expired'"
                        " WHERE status = 'pending' AND expires_at IS NOT NULL AND expires_at <= ?") now]))

(defn proposal [connectable context id]
  (db/query-one connectable [(str "SELECT " columns ", tags::text AS tags FROM " (db/schema-ident context)
                                  ".command_proposals WHERE id = ?") id]))

(def ^:private statuses #{"pending" "approving" "approved" "rejected" "expired" "forgotten"})

(defn page
  "skilj's `list_command_proposals_page`: after expiring what is due, at most
  `limit` proposals in creation order after the cursor `[created-at id]`,
  of the status and type when given, and within the grant's scope."
  [ds context {:keys [status command-type scope after limit]}]
  (expire! ds context (now-odt))
  (let [s (db/schema-ident context)]
    (db/query ds (cond-> [(str "SELECT " columns " FROM " s ".command_proposals p WHERE (?::text IS NULL OR status = ?)"
                               " AND (?::text IS NULL OR command_type_name = ?)"
                               (when after " AND (created_at, id) > (?, ?)")
                               (when scope
                                 (str " AND (SELECT CASE WHEN ct.owner_tag_key IS NULL THEN TRUE ELSE EXISTS ("
                                      " SELECT 1 FROM jsonb_array_elements(p.tags) t WHERE t->>'key' = ct.owner_tag_key"
                                      " AND jsonb_typeof(t->'value') = 'string' AND t->>'value' = ?) END FROM "
                                      s ".command_types ct WHERE ct.name = p.command_type_name)"))
                               " ORDER BY created_at, id LIMIT ?")
                          status status command-type command-type]
          after (into after)
          scope (conj scope)
          true (conj limit)))))

;; --- deciding -----------------------------------------------------------------------

(def ^:private stale-after (Duration/ofMinutes 10))

(defn- in-scope? [ds context gr {:keys [command_type_name tags]}]
  (or (nil? (:scope gr))
      (let [owner (:owner_tag_key (db/query-one ds [(str "SELECT owner_tag_key FROM " (db/schema-ident context)
                                                         ".command_types WHERE name = ?") command_type_name]))]
        (and (some? (db/query-one ds [(str "SELECT 1 FROM " (db/schema-ident context) ".command_types WHERE name = ?")
                                      command_type_name]))
             (or (nil? owner)
                 (some #(and (= owner (get % "key")) (= (:scope gr) (get % "value"))) (json/read-str tags)))))))

(defn- expired-at?
  "Whether the proposal's deadline passed by `now`."
  [p ^OffsetDateTime now]
  (when-let [^java.time.Instant at (some-> (:expires_at p) db/->instant)]
    (not (.isAfter at (.toInstant now)))))

(defn- claim!
  "skilj's `claim_command_proposal`: the proposal marked `approving` by the
  grant `gr` (`{:role-id :level :scope}` of the Role `role`)."
  [ds context id gr role decision now]
  (expire! ds context now)
  (let [not-found #(fail :command-proposal-not-found (str "no command proposal with id " (pr-str id)
                                                          " exists in this bounded context") {:id id})
        p (or (proposal ds context id) (not-found))
        _ (when-not (in-scope? ds context gr p) (not-found))
        pol (or (policy ds context (:command_type_name p)) {})
        stale-cutoff (.minus ^OffsetDateTime now ^java.time.temporal.TemporalAmount stale-after)]
    (when (not= :admin (:level gr)) (fail :insufficient-access-level "this grant's access level is too low for this action"))
    (when (and (:approver_role pol) (not= (:approver_role pol) (:name role)))
      (fail :insufficient-approval-role (str "this command type must be approved by a Role named "
                                             (pr-str (:approver_role pol)))
            {:required (:approver_role pol)}))
    (when (and (= :approve decision) (not (:allow_self_approval pol)))
      (when-let [proposer (db/query-one ds ["SELECT external_subject FROM roles WHERE id = ?" (:metadata_client_id p)])]
        (when (= (:external_subject proposer) (:external-subject role))
          (fail :self-approval-not-allowed "the account that proposed this command may not approve it"))))
    (let [status (:status p)
          expired? (expired-at? p now)]
      (cond
        (and (= "pending" status) expired?) (fail :command-proposal-expired "this command proposal's approval deadline has passed")
        (= "pending" status) nil
        (and (= "approving" status) (:decided_at p)
             (not (.isAfter ^java.time.Instant (db/->instant (:decided_at p)) (.toInstant ^OffsetDateTime stale-cutoff))))
        (log/warnf "skilj: taking over a stale approval claim on proposal %s in %s" id context)
        (= "expired" status) (fail :command-proposal-expired "this command proposal's approval deadline has passed")
        :else (fail :command-proposal-not-pending (str "this command proposal is " status ", not pending approval")
                    {:status status})))
    (when-not (db/query-one ds [(str "UPDATE " (db/schema-ident context) ".command_proposals"
                                     " SET status = 'approving', decided_at = ?, decided_by_role_id = ?"
                                     " WHERE id = ? AND ((status = 'pending' AND (expires_at IS NULL OR expires_at > ?))"
                                     " OR (status = 'approving' AND decided_at <= ?)) RETURNING id")
                                now (:role-id gr) id now stale-cutoff])
      (fail :command-proposal-not-pending "this command proposal is claimed, not pending approval" {:status "claimed"}))
    (proposal ds context id)))

(defn- finish! [ds context id status reason kind command-id now]
  (db/execute! ds [(str "UPDATE " (db/schema-ident context) ".command_proposals SET status = ?, decided_at = ?,"
                        " rejection_reason = ?, rejection_kind = ?, command_external_id = ?"
                        " WHERE id = ? AND status = 'approving'")
                   status now reason kind command-id id]))

(defn- release! [ds context id]
  (db/execute! ds [(str "UPDATE " (db/schema-ident context) ".command_proposals"
                        " SET status = 'pending', decided_at = NULL, decided_by_role_id = NULL"
                        " WHERE id = ? AND status = 'approving'") id]))

(defn approval-key
  "skilj's `approval_idempotency_key`: the proposal's own key, or one
  reserved for it."
  [p]
  (or (:idempotency_key p) (str "skilj-approval:" (:id p))))

(defn- settle-reclaimed!
  "A proposal claimed again after a crash: approved already when its key was
  used, expired when its deadline passed. True when it was approved."
  [ds context p now]
  (cond
    (db/query-one ds [(str "SELECT 1 FROM " (db/schema-ident context) ".idempotency_keys WHERE command_type_name = ?"
                           " AND client_id = ? AND idempotency_key = ?")
                      (:command_type_name p) (:metadata_client_id p) (approval-key p)])
    (do (finish! ds context (:id p) "approved" nil nil nil now) true)

    (expired-at? p now)
    (do (finish! ds context (:id p) "expired" nil nil nil now)
        (fail :command-proposal-expired "this command proposal's approval deadline has passed"))

    :else false))

(defn reject!
  "skilj's `reject_command_proposal`. Returns the proposal row."
  [ds context id gr role reason]
  (let [now (now-odt)
        p (claim! ds context id gr role :reject now)]
    (when (settle-reclaimed! ds context p now)
      (fail :command-proposal-not-pending "this command proposal is approved, not pending approval" {:status "approved"}))
    (db/execute! ds [(str "UPDATE " (db/schema-ident context) ".command_proposals SET status = 'rejected',"
                          " rejection_reason = ?, decided_at = ? WHERE id = ? AND status = 'approving'")
                     reason now id])
    (proposal ds context id)))

(defn- subject-forgotten-since?
  "Whether a subject the payload names through its type's sensitive or
  subject-encrypted blob fields lost its key since `since`."
  [ds context fields blob-fields payload-json since]
  (let [parsed (try (json/read-str payload-json) (catch Exception _ nil))]
    (boolean
     (some (fn [[k v]]
             (db/query-one ds [(str "SELECT 1 FROM " (db/schema-ident context) ".encryption_keys WHERE subject_key = ?"
                                    " AND subject_value = ? AND status = 'destroyed' AND destroyed_at >= ?") k v since]))
           (when parsed (distinct (concat (enc/subjects fields parsed) (blobs/subjects blob-fields parsed))))))))

(defn approve!
  "skilj's `approve_command_proposal`: claims the proposal, decides its
  command (`submit` is called with the revealed payload and the submission
  options) and records the outcome. Returns `{:proposal row :outcome
  submit's answer}`."
  [ds context id gr role key-service submit]
  (let [now (now-odt)
        p (claim! ds context id gr role :approve now)
        _ (settle-reclaimed! ds context p now)
        ct (or (db/query-one ds [(str "SELECT sensitive_fields::text AS sensitive_fields, blob_fields::text AS blob_fields"
                                      " FROM " (db/schema-ident context)
                                      ".command_types WHERE name = ?") (:command_type_name p)])
               (do (release! ds context id)
                   ;; skilj's row_not_found: a database error.
                   (throw (RuntimeException. "the proposal's command type is gone"))))
        fields (enc/sensitive-fields (:sensitive_fields ct))
        payload-json (try
                       (let [parsed (json/read-str (:payload p))]
                         (if (empty? (enc/subjects fields parsed))
                           (:payload p)
                           (do (when-not key-service
                                 (fail :encryption-master-key-not-configured
                                       "sensitive_fields declares a field to encrypt, but no key provider was configured (SkiljBuilder::key_provider)"))
                               (json/write-str (enc/reveal fields parsed
                                                           (fn [k v] (enc/active-data-key key-service ds context k v)))))))
                       (catch Exception e
                         (when (subject-forgotten-since? ds context fields (blobs/fields-of (:blob_fields ct)) (:payload p) (:created_at p))
                           (finish! ds context id "forgotten" nil nil nil now)
                           (fail :command-proposal-subject-forgotten
                                 "a subject this command proposal names was forgotten, so it can no longer be approved"))
                         (release! ds context id)
                         (throw e)))
        outcome (try (submit payload-json {:client-id (:metadata_client_id p)
                                           :correlation-id (:metadata_correlation_id p)
                                           :causation-id (:metadata_causation_id p)
                                           :idempotency-key (approval-key p)})
                     (catch Exception e (release! ds context id) (throw e)))]
    (case (:outcome outcome)
      :accepted (finish! ds context id "approved" nil nil (get-in outcome [:command :id]) now)
      :rejected (finish! ds context id "rejected" (:reason outcome) (:kind outcome) nil now)
      :deduplicated (finish! ds context id "approved" nil nil nil now))
    {:proposal (proposal ds context id) :outcome outcome}))
