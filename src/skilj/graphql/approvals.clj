(ns skilj.graphql.approvals
  "skilj-graphql's command approval: `commandProposals`, `approveCommand`
  and `rejectCommand` (see `skilj.approvals`)."
  (:require [clojure.string :as str]
            [skilj.access :as access]
            [skilj.approvals :as approvals]
            [skilj.db :as db]
            [skilj.graphql :as g]
            [skilj.graphql.resolvers :as r]
            [skilj.json :as json]))

(defn- ds [ctx] (get-in ctx [:engine :ds]))

(defn- json-list [s] (or (some-> s json/read-str) []))

(defn- proposal-object
  "skilj-graphql's `render_proposal`: the proposal with its payload as the
  grant may see it."
  [ctx gr context p]
  (let [ct (or (r/command-type-row (ds ctx) context (:command_type_name p))
               (throw (r/not-found "CommandType" (:command_type_name p))))
        created (db/->instant (:created_at p))]
    {"id" (:id p) "boundedContext" context "commandTypeName" (:command_type_name p)
     "payload" (r/render ctx gr (access/role (ds ctx) (:role-id gr))
                         {:payload-json (:payload p) :sensitive-fields (json-list (:sensitive_fields ct))
                          :private-fields (json-list (:private_fields ct)) :client-id (:metadata_client_id p)}
                         (r/grantee-grants (ds ctx) context (:role-id gr)) context)
     "status" (str/upper-case (:status p)) "proposedBy" (:metadata_client_id p)
     "createdAt" (r/rfc3339 created)
     "expiresAt" (r/rfc3339 (some-> (:expires_at p) db/->instant))
     "decidedAt" (r/rfc3339 (some-> (:decided_at p) db/->instant))
     "decidedByRoleId" (:decided_by_role_id p) "rejectionReason" (:rejection_reason p)
     "rejectionKind" (:rejection_kind p) "commandId" (:command_external_id p)
     "cursor" (r/cursor created (:id p))}))

(r/resolve! "commandProposals"
  (fn [ctx {:strs [boundedContext commandTypeName status after]} _]
    (let [gr (r/admin-grant! ctx boundedContext)
          cursor (when after
                   (or (r/decode-cursor after)
                       (throw (g/coded-error "invalid_cursor" (str (json/write-ordered after) " is not a commandProposals cursor")))))]
      (mapv #(proposal-object ctx gr boundedContext %)
            (approvals/page (ds ctx) boundedContext
                            {:status (some-> status str str/lower-case) :command-type commandTypeName
                             :scope (:scope gr) :after cursor
                             :limit (max 1 (get-in ctx [:engine :max-events-per-read] 1000))})))))

(r/resolve! "approveCommand"
  (fn [ctx {:strs [boundedContext proposalId]} _]
    (let [caller (r/caller! ctx)
          gr (r/admin-grant! ctx boundedContext)
          engine (:engine ctx)
          submit (fn [payload-json opts]
                   (let [p (approvals/proposal (ds ctx) boundedContext proposalId)
                         definition (or (r/command-definition ctx boundedContext (:command_type_name p))
                                        (throw (g/coded-error "no_decider_registered"
                                                              "this CommandType has no decide() registered in the running process")))]
                     ((requiring-resolve 'skilj.commands/submit!)
                      (ds ctx) boundedContext (:command_type_name p) nil definition
                      (merge opts {:raw-payload payload-json :approved true
                                   :instance-id (:instance-id engine) :key-service (:key-service engine) :blind-index (:blind-index engine)
                                   :payload-limits (:payload-limits engine)
                                   :sync-projections (into {} (map (juxt :name identity))
                                                           (filter :sync (:projections (r/declared-context ctx boundedContext))))}))))
          {:keys [proposal outcome]} (approvals/approve! (ds ctx) boundedContext proposalId gr caller
                                                          (:key-service engine) submit)]
      {"accepted" (not= :rejected (:outcome outcome))
       "rejectionReason" (:reason outcome) "rejectionKind" (:kind outcome)
       "triggeredEventSequences" (case (:outcome outcome)
                                   :accepted (mapv :sequence (:events outcome))
                                   :deduplicated (vec (:sequences outcome))
                                   nil)
       "proposal" (proposal-object ctx gr boundedContext proposal)})))

(r/resolve! "rejectCommand"
  (fn [ctx {:strs [boundedContext proposalId reason]} _]
    (let [caller (r/caller! ctx)
          gr (r/admin-grant! ctx boundedContext)
          p (approvals/reject! (ds ctx) boundedContext proposalId gr caller reason)]
      {"accepted" false "rejectionReason" reason "rejectionKind" "rejected_by_approver" "triggeredEventSequences" nil
       "proposal" (proposal-object ctx gr boundedContext p)})))
