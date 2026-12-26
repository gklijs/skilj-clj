(ns skilj.core
  "skilj for Clojure: event sourcing with Dynamic Consistency Boundaries on
  Postgres, in the same database layout as skilj (Rust). Both can run against
  one database - in the same bounded context or in different ones - and an
  application can move from one to the other without migrating data.

    (def app
      (skilj/start!
       {:database-url \"postgres://postgres:postgres@localhost:5432/wallet\"
        :client-id \"wallet-service\"
        :contexts {\"wallet\" wallet/context}}))

    (skilj/submit! app \"wallet\" \"Withdraw\" {:wallet_id \"w1\" :amount 10})

  See README.md for defining a bounded context."
  (:require [skilj.access :as access]
            [skilj.adapters :as adapters]
            [skilj.agent :as agent]
            [skilj.agent-tools :as agent-tools]
            [skilj.blind :as blind]
            [skilj.blobs :as blobs]
            [skilj.caller-reads :as caller-reads]
            [skilj.commands :as commands]
            [skilj.context :as context]
            [skilj.db :as db]
            [skilj.encryption :as enc]
            [skilj.deadlines :as deadlines]
            [skilj.routes :as routes]
            [skilj.erasure :as erasure]
            [skilj.stances :as stances]
            [skilj.payload-limits :as pl]
            [skilj.events :as events]
            [skilj.graphql.federation :as federation]
            [skilj.ids :as ids]
            [skilj.json :as json]
            [skilj.master-keys :as master-keys]
            [skilj.migrate :as migrate]
            [skilj.preflight :as preflight]
            [skilj.projections :as projections]
            [skilj.query :as q]
            [skilj.refusals :as refusals]
            [skilj.registry :as registry]
            [skilj.rest :as rest]
            [skilj.retention :as retention]
            [skilj.scheduler :as scheduler]
            [skilj.secrets :as secrets]
            [skilj.slow-commands :as slow]
            [skilj.snapshots :as snapshots]
            [skilj.tokens :as tokens]
            [skilj.upcast :as upcast]
            [skilj.upgrade :as upgrade]
            [skilj.worker :as worker]))

;; Decisions and query items, for decide functions and command types.
(def event commands/event)
(def accept commands/accept)
(def reject commands/reject)
(def nothing
  "A consistency query item matching no event: `:consistency-query
  [(skilj/nothing)]` says decide needs no history."
  q/nothing)

(defn snapshot-item
  "A consistency query item reading `snapshot`'s state (a snapshot
  definition, or its name and tag key) for the tag value the payload's
  `field` derives - skilj's `QueryItemMapping::snapshot`. decide's context
  then holds the state, brought up to date, under `:snapshots` (see
  `snapshot-state`), and not the events. The command type must map `field`
  under the snapshot's tag key among its `:tag-mappings`."
  ([snapshot field] (q/snapshot-item (:name snapshot) (:tag-key snapshot) field))
  ([snapshot-name tag-key field] (q/snapshot-item snapshot-name tag-key field)))

(defn snapshot-state
  "In decide, snapshot `snapshot-name`'s state for `tag-value`, as of the
  command's read: one of the values the query's snapshot items derive, else
  nil - skilj's `Decision::snapshot`."
  [decision-context snapshot-name tag-value]
  (get-in decision-context [:snapshots snapshot-name tag-value]))

;; Reading payloads written under an older schema version (skilj's
;; upcast_payload); see skilj.upcast.
(def upcast-payload upcast/upcast-payload)
(def upcast upcast/upcast)

(defn- by-name [defs] (into {} (map (juxt :name identity)) defs))

(declare run-deadlines! run-routes! catch-up-snapshots!)

(defn- retention-options
  "The two retentions from start!'s options: absent means skilj's default,
  nil means keep forever."
  [options]
  {:idempotency-key-retention (get options :idempotency-key-retention
                                   retention/default-idempotency-key-retention)
   :deadline-retention (get options :deadline-retention retention/default-deadline-retention)})

(defn start!
  "Connects, migrates, upgrades every bounded context an older skilj left
  behind (skilj.upgrade), creates and registers the declared bounded
  contexts, and starts the background worker.

  Config:
    :database-url / :datasource   a postgres:// or jdbc: URL, a map, or a DataSource
    :contexts                     {\"name\" {:event-types [..] :command-types [..] :projections [..]
                                  :snapshots [..]}} (see skilj.snapshots for snapshots)
    :client-id                    recorded as the client of every command (default \"skilj-clj\")
    :application-version          optional integer, skilj's registered_by_version
    :schema-changes               :apply (default) upgrades the schema at start; :refuse
                                  (skilj's SchemaChanges::Refuse) refuses a schema that needs
                                  upgrading (schema_upgrade_required) and leaves the indexes
                                  built concurrently to the worker - for instances started
                                  after a deploy job ran skilj.preflight/migrate!
    :background?                  run the worker (default true)
    :poll-interval-ms             worker poll interval (default 1000)
    :scheduler-interval-ms        how often the worker raises scheduled event types (default 1000)
    :max-items-per-batch          the most items one batch call takes (default 100)
    :max-events-per-read          the most events one read over REST serves (default 1000)
    :read-cursor-checkout-lease   how long a manual-ack read cursor's served batch stays claimed,
                                  a java.time.Duration (default 5 minutes)
    :key-provider                 encrypts sensitive fields: (skilj.encryption/key-file-provider path),
                                  the key file skilj (Rust) instances on the database use too, or
                                  (skilj.vault/vault-transit-provider-from-env key), the Vault or
                                  OpenBao Transit key they use
    :legacy-encryption-master-key the raw master key (32 bytes, or 64 hex digits) a version of skilj
                                  before key providers wrapped data keys under, skilj's
                                  legacy_encryption_master_key: read only to unwrap those until the
                                  worker has rewrapped them with the :key-provider, after which it can
                                  be removed. Startup refuses to start without it while such data
                                  keys are stored (encryption_legacy_master_key_required)
    :master-key-rotation          skilj's MasterKeyRotation, each key over its default: :every (a
                                  java.time.Duration; nil, the default, rotates only on request),
                                  :retire-after (30 days: how long after the rewrap the versions below
                                  are retired at the provider) and :check-interval (1 minute: how
                                  often the worker checks the keys' lifecycle; see skilj.master-keys)
    :blind-index-key              the root key blind tags are hashed with (32 bytes, or 64 hex digits),
                                  the one skilj (Rust) instances on the database are configured with;
                                  needed once a context declares :blind-tags (see skilj.blind)
    :previous-blind-index-keys    the keys it replaced, oldest first: startup rotates every stored
                                  blind tag to the current one
    :identity-provider            enables the GraphQL surface: {:jwks-url :issuer :audiences [..]
                                  :algorithm :rs256}, the identity provider whose JWTs name callers
                                  (see skilj.access/identity-provider)
    :max-payload-bytes            the largest payload stored, in bytes (default 256 KiB); a bounded
                                  context's own limit, set through skilj's setPayloadLimits, wins
    :warn-payload-bytes           payloads larger than this are logged (default 64 KiB, when below
                                  the maximum; nil never logs)
    :route-retry, :deadline-retry how a failing cross-context route or deadline command is retried
                                  before it is parked: {:initial-ms :multiplier :max-ms
                                  :max-attempts :max-elapsed-ms}, default skilj-retry's (1 s,
                                  doubling, at most 5 minutes apart, 5 attempts)
    :idempotency-key-retention    how long a recorded idempotency key, of a command or of an external
                                  message, keeps deduplicating at least, a java.time.Duration (default
                                  48 hours); nil keeps them forever. The worker deletes expired ones
                                  in every bounded context, as skilj does
    :deadline-retention           how long a resolved deadline (fired, cancelled, parked or forgotten)
                                  is kept, a java.time.Duration (default 30 days); nil keeps them
    :slow-command-read-warning    a command's read before the lock taking longer than this, a
                                  java.time.Duration (default 250 ms), is logged; nil never logs
    :slow-command-decide-warning  a decide taking longer than this, before the lock or again under it,
                                  a java.time.Duration (default 10 ms), is logged; nil never logs. Each
                                  command type warns at most once a minute per kind (see
                                  skilj.slow-commands for which submissions are timed)
    :blob-store                  where blob bytes are kept, a skilj.blobs/BlobStore (default the
                                  bounded context's own blob_bytes table, as skilj's PostgresBlobStore;
                                  skilj.s3/s3-blob-store keeps them in S3, as skilj-blob-s3)
    :max-blob-bytes               the most bytes one blob may hold (default 64 MiB)
    :blob-orphan-grace            how long an uploaded blob nothing references survives, a
                                  java.time.Duration (default 24 hours)
    :graphql-limits               skilj's GraphqlLimits, each key over its default (see
                                  skilj.graphql.limits/defaults): :max-request-body-bytes (2 MiB, for
                                  a POST body and a websocket message), :max-depth (24),
                                  :max-complexity (2000), :max-expensive-fields (10),
                                  :max-subscriptions-per-connection (100), :websocket-init-timeout
                                  (10 s) and :websocket-ping-interval (30 s; nil never pings)
    :graphql-federation           makes /graphql an Apollo Federation v2 subgraph, skilj's
                                  FederationOptions: {:prefix \"ledger\" :publish [\"banking\"]}. The
                                  prefix (ASCII letters and digits, starting with a letter) goes in
                                  front of every type and root field; :publish names the bounded
                                  contexts in the description a router composes (see federation-sdl)
    :agent-endpoint               serves the command types marked :agent-callable to AI agents, as MCP
                                  tools at POST /v1/mcp (skilj's agent_router; see skilj.agent): true,
                                  or {:url \"https://api.example.com/v1/mcp\"}, the endpoint's public
                                  URL (skilj's agent_endpoint_url), which turns on OAuth discovery and
                                  accepts only JWTs whose audience is that URL. Needs the
                                  :identity-provider for that, and for JWTs at all; command tokens
                                  work without. Off by default"
  [{:keys [database-url datasource contexts client-id application-version background?
           poll-interval-ms scheduler-interval-ms max-items-per-batch max-events-per-read
           read-cursor-checkout-lease key-provider identity-provider blind-index-key
           previous-blind-index-keys]
    :or {client-id "skilj-clj" background? true poll-interval-ms 1000
         scheduler-interval-ms 1000 max-items-per-batch adapters/default-max-items-per-batch}
    :as options}]
  ;; Everything skilj refuses before connecting, the first refusal thrown
  ;; (skilj.doctor reports them all).
  (refusals/check! options)
  (let [refuse? (= :refuse (:schema-changes options))
        rotation (master-keys/rotation-config (:master-key-rotation options))
        contexts (snapshots/attach contexts)
        ds (db/datasource (or datasource database-url
                              (throw (ex-info "start! needs :database-url or :datasource"
                                              {:skilj/error :invalid-config}))))
        blind-index (blind/index (cond-> (vec previous-blind-index-keys) blind-index-key (conj blind-index-key))
                                 (into {} (for [[c {:keys [blind-tags]}] contexts, d blind-tags]
                                            [[c (:tag-key d)] d]))
                                 (fn [c] (when-not (contains? contexts c)
                                           (:dispatch_template (db/query-one ds ["SELECT dispatch_template FROM bounded_contexts
                                                                                  WHERE name = ?" c])))))]
    (try
      ;; skilj's build(), in its order (docs/architecture.md §249): the
      ;; global migrations, the admin context, every bounded context's
      ;; patches and the indexes built concurrently, the access trail
      ;; (whose event types need the patched columns), and then the level
      ;; this holds recorded.
      ;; With :schema-changes :refuse (skilj's SchemaChanges::Refuse) a
      ;; schema that needs upgrading is refused first, and the indexes
      ;; built concurrently are left to the background.
      (when refuse? (preflight/refuse-unless-up-to-date! ds))
      (migrate/migrate! ds)
      (access/ensure-admin-context! ds)
      (upgrade/upgrade-contexts! ds {:concurrent-indexes? (not refuse?)})
      (access/ensure-trail! ds)
      (migrate/record-schema-level! ds)
      (let [key-service (some-> key-provider (enc/key-service (:legacy-encryption-master-key options)))]
        (when key-service
          ;; Refuses data keys this process could not read, then records the
          ;; default key's version in use.
          (master-keys/check-encryption-keys! ds key-service))
        (doseq [[name _] contexts]
          (context/ensure-context! ds name))
        ;; Before the types, which map the blind keys (docs/architecture.md §205).
        (let [pending (blind/check-stored! ds blind-index)]
          (doseq [[c {:keys [blind-tags]}] (sort-by key contexts), d (sort-by :tag-key blind-tags)]
            (blind/register! ds blind-index c d))
          (blind/rotate! ds blind-index pending))
        (doseq [[name definition] contexts]
          (registry/register-context! ds name definition application-version))
      (let [subscriptions (atom {})
            engine {:ds ds
                    :owns-datasource? (nil? datasource)
                    :client-id client-id
                    :instance-id (ids/token-id)
                    :contexts contexts
                    :max-items-per-batch max-items-per-batch
                    :key-service key-service
                    :master-key-rotation rotation
                    :blind-index blind-index
                    :payload-limits (pl/base options)
                    :slow-warnings (slow/warnings options)
                    :route-retry (:route-retry options)
                    :deadline-retry (:deadline-retry options)
                    :retention (retention-options options)
                    :identity-provider (some-> identity-provider access/identity-provider)
                    :bootstrap (atom (when identity-provider (access/bootstrap-secret ds)))
                    :max-events-per-read (max 1 (or max-events-per-read 1000))
                    :read-cursor-checkout-lease (or read-cursor-checkout-lease (java.time.Duration/ofMinutes 5))
                    :blob-store (or (:blob-store options) (blobs/postgres-store ds))
                    :max-blob-bytes (or (:max-blob-bytes options) blobs/default-max-blob-bytes)
                    :blob-orphan-grace (or (:blob-orphan-grace options) blobs/default-orphan-grace)
                    :graphql-limits (:graphql-limits options)
                    :graphql-federation (federation/options (:graphql-federation options))
                    :agent-endpoint (agent/options (:agent-endpoint options) identity-provider)
                    :agent-tools (agent-tools/marked-commands contexts)
                    :subscriptions subscriptions}]
        (when (:graphql-federation engine) ((requiring-resolve 'skilj.graphql/warn-unpublishable!) engine))
        (assoc engine :stop-worker
               (when background?
                 (worker/start! {:ds ds :contexts contexts :subscriptions subscriptions
                                 :tick-deadlines (fn [] (run-routes! engine) (run-deadlines! engine))
                                 :retention (:retention engine)
                                 :master-keys (when key-service #(master-keys/tick! ds key-service rotation))
                                 :master-key-interval-ms (.toMillis ^java.time.Duration (:check-interval rotation))
                                 :collect-blobs (fn [] (blobs/collect-all! ds (:blob-store engine) (:blob-orphan-grace engine)))
                                 :blob-collection-interval-ms (min 60000 (max 1 (.toMillis ^java.time.Duration
                                                                                         (:blob-orphan-grace engine))))
                                 :key-service (:key-service engine) :blind-index (:blind-index engine) :payload-limits (:payload-limits engine)
                                 :poll-interval-ms poll-interval-ms
                                 :scheduler-interval-ms scheduler-interval-ms
                                 :instance-id (:instance-id engine)
                                 :index-first-wait-ms (when refuse? 0)})))))
      (catch Throwable t
        (when (nil? datasource) (db/close-datasource ds))
        (throw t)))))

(defn federation-sdl
  "The description a router composes when `/graphql` is a federation
  subgraph (`start!`'s `:graphql-federation`): federation SDL for the
  published bounded contexts, the text `_service { sdl }` answers with, for
  a deploy pipeline to hand `rover subgraph publish --schema` or `hive
  schema:publish`. Nil when `/graphql` isn't a subgraph."
  [engine]
  ((requiring-resolve 'skilj.graphql/published-sdl) engine))

(defn agent-tool-definitions
  "The tool definitions of the command types marked `:agent-callable` in
  `contexts` (as `start!` takes them), sorted by name - skilj's
  `agent_tool_definitions`: `[{\"name\" \"description\" \"inputSchema\"}]`, the
  `tools` the agent endpoint lists, for an agent framework's own function
  calling. Connects to nothing. Throws `:agent-tool-refused` for a marked
  command type that can't be a tool, as `start!` does."
  [contexts]
  (agent-tools/definitions contexts))

(defn stop!
  "Stops the worker and closes the pool start! opened."
  [{:keys [stop-worker ds owns-datasource?] :as engine}]
  (when stop-worker (stop-worker))
  (when-let [stop-subscriptions (resolve 'skilj.graphql.subscriptions/stop!)]
    (stop-subscriptions engine))
  (when owns-datasource? (db/close-datasource ds)))

(def retract
  "A decision's `EventRetracted` of the event at `position` - `(retract
  position ground reason)`, `ground` `:wrong-data-submitted`,
  `:processed-wrongly` or `:reinterpretation`. The bounded context declares
  `:retractions`. See `skilj.stances`."
  stances/retract)

(def doubt
  "A decision's `EventDoubted` of the event at `position` - `(doubt position
  reason)`. The bounded context declares `:doubts`."
  stances/doubt)

(def lift-doubt
  "A decision's `DoubtLifted` - `(lift-doubt position reason)`."
  stances/lift-doubt)

(def requiring-target-tags
  "A retraction or doubt requiring its target to carry one of the command's
  own values of each tag key - `(requiring-target-tags stance [\"wallet\"])`."
  stances/requiring-target-tags)

(defn- context-def
  "The declaration of `context`: its own, or for a tenant created from a
  template (over GraphQL) its template's - skilj dispatches a tenant to its
  template's code."
  [engine context]
  (or (get-in engine [:contexts context])
      (some->> (db/query-one (:ds engine) ["SELECT dispatch_template FROM bounded_contexts WHERE name = ?" context])
               :dispatch_template
               (get (:contexts engine)))
      (throw (ex-info (str "bounded context " context " isn't declared")
                      {:skilj/error :unknown-bounded-context :bounded-context context}))))

(defn submit!
  "Submits a command of a declared command type. `opts`: `:idempotency-key`,
  `:correlation-id`, `:causation-id`, `:client-id`.

  Returns `{:outcome :accepted :command .. :events [..]}`,
  `{:outcome :rejected :kind .. :reason .. :matching-events [..]}`,
  `{:outcome :deduplicated :sequences [..]}` or, for a type with an approval
  policy, `{:outcome :pending-approval :proposal-id ..}` (an admin approves
  it over GraphQL, where it is decided); throws ex-info with a
  `:skilj/error` key for anything that isn't a decision (invalid payload,
  unregistered type, ...)."
  ([engine context command-type payload] (submit! engine context command-type payload {}))
  ([engine context command-type payload opts]
   (let [{cmds :command-types projs :projections} (context-def engine context)
         definition (or (get (by-name cmds) command-type)
                        (throw (ex-info (str "command type " command-type " isn't declared in " context)
                                        {:skilj/error :unknown-command-type :command-type command-type})))]
     (commands/submit! (:ds engine) context command-type payload definition
                       (merge {:client-id (:client-id engine)
                               :instance-id (:instance-id engine)
                               :key-service (:key-service engine) :blind-index (:blind-index engine) :payload-limits (:payload-limits engine)
                               :slow-warnings (:slow-warnings engine)
                               :sync-projections (by-name (filter :sync projs))}
                              opts)))))

(defn- command-definition [engine context command-type]
  (or (get (by-name (:command-types (context-def engine context))) command-type)
      (throw (ex-info (str "command type " command-type " isn't declared in " context)
                      {:skilj/error :unknown-command-type :command-type command-type}))))

(defn dry-run
  "What the command's decide would say right now, without submitting it -
  skilj's DryRunCommand, in-process. Nothing is written. Returns `{:accepted
  true :events [..]}` with the events it would append, or `{:accepted false
  :kind .. :reason ..}`, either way with the `:matching-events` it decided
  from (the last 1000). Throws as `submit!` does for what isn't a decision."
  [engine context command-type payload]
  (dissoc (commands/dry-run (:ds engine) context command-type payload
                            (command-definition engine context command-type) {:key-service (:key-service engine) :blind-index (:blind-index engine)})
          :all-matching-events))

(defn submit-batch!
  "Submits several commands in order - skilj's SubmitCommandBatch. Each item
  is `{:command-type :payload}` plus `submit!`'s opts, and gets the outcome it
  would get submitted alone right after the one before; a refused one is
  `{:outcome :failed :error .. :message ..}` and the items after it still
  run. More than `:max-items-per-batch` items are refused whole
  (`:too-many-items`). Not a transaction."
  [engine context items]
  (adapters/batch items (:max-items-per-batch engine) false
                  (fn [{:keys [command-type payload] :as item}]
                    (submit! engine context command-type payload
                             (select-keys item [:idempotency-key :correlation-id :causation-id :client-id])))))

(defn- trigger-target [engine credential]
  (let [token (adapters/command-token (:ds engine) credential)
        context (:bounded-context token)]
    [token context (command-definition engine context (:command-type token))]))

(defn trigger!
  "Submits a command through a command token - skilj's
  AuthoriseCommandTrigger and ProcessCommand. `credential` is the token's
  `<id>.<secret>`; its command type is the command's, and its id the
  command's client id. `opts`: `:idempotency-key`, `:correlation-id`,
  `:causation-id`. Returns what `submit!` returns; throws ex-info with
  `:skilj/error` when refused (`:token-not-active`,
  `:rest-trigger-not-allowed`, `:grant-scope-mismatch`, ...)."
  ([engine credential payload] (trigger! engine credential payload {}))
  ([engine credential payload opts]
   (let [[token context definition] (trigger-target engine credential)
         {projs :projections} (context-def engine context)]
     (commands/submit! (:ds engine) context (:command-type token) payload definition
                       (merge (select-keys opts [:idempotency-key :correlation-id :causation-id])
                              {:client-id (:id token)
                               :instance-id (:instance-id engine)
                               :sync-projections (by-name (filter :sync projs))
                               :key-service (:key-service engine) :blind-index (:blind-index engine) :payload-limits (:payload-limits engine)
                               :slow-warnings (:slow-warnings engine)
                               :authorise (adapters/owner-scope-check token)})))))

(defn trigger-batch!
  "Triggers several commands through one command token, in order - skilj's
  TriggerCommandBatch. Each item is `{:payload ..}` plus `trigger!`'s opts.
  As `submit-batch!`, and `opts` `:stop-at-first-failure` answers every item
  after the first refused one `{:outcome :not-processed}`. A rejection is an
  answer and never stops the batch."
  ([engine credential items] (trigger-batch! engine credential items {}))
  ([engine credential items {:keys [stop-at-first-failure]}]
   (adapters/batch items (:max-items-per-batch engine) stop-at-first-failure
                   (fn [{:keys [payload] :as item}] (trigger! engine credential payload item)))))

(defn dry-run-trigger
  "What triggering the command through the command token would decide right
  now - skilj's DryRunTriggerCommand. Nothing is written. Answers only what
  a trigger tells its token: `{:accepted true}` or `{:accepted false :kind ..
  :reason ..}`."
  [engine credential payload]
  (let [[token context definition] (trigger-target engine credential)]
    (select-keys (commands/dry-run (:ds engine) context (:command-type token) payload definition
                                   {:authorise (adapters/owner-scope-check token)
                                    :key-service (:key-service engine) :blind-index (:blind-index engine) :payload-limits (:payload-limits engine)})
                 [:accepted :kind :reason])))

(defn events
  "Events of a bounded context in sequence order, as stored and without
  access checks (see `query-events` for a caller's read). `opts`: `:after`
  (exclusive, default -1), `:limit` (default 1000), `:types`."
  ([engine context] (events engine context {}))
  ([engine context opts] (events/read-events (:ds engine) context opts)))

(defn matching-events
  "The events a query selects, e.g. `[{:event-types [\"Deposited\"] :tags
  [{:key \"wallet\" :value \"w1\"}]}]`, in sequence order, without access
  checks."
  [engine context query]
  (q/select-matching query (events/matching (:ds engine) context query)))

(defn latest-sequence [engine context]
  (events/latest-sequence (:ds engine) context))

(defn projection
  "One projection instance's `{:state .. :as-of-sequence ..}` as stored, or
  nil, without access checks (see `query-projection` for a caller's read).
  `key` is \"\" for a projection without keys."
  ([engine context projection-name] (projection engine context projection-name ""))
  ([engine context projection-name key]
   (projections/state (:ds engine) context projection-name key)))

;; Reads as a caller, with the checks skilj's GraphQL and REST surfaces make;
;; see skilj.caller-reads for the callers and what an event shows them.

(defn query-events
  "The events of `context` the caller may read - skilj's QueryEvents, as
  GraphQL's `queryEvents` answers it. The caller is `{:role-id ..}`,
  `{:external-subject ..}` or `{:jwt ..}`, and needs an active admin grant
  in `context`. `opts`: `:event-types` (none is every type), `:tags` (an
  event carrying any of them: `{:key .. :value ..}`, with `:plaintext true`
  to look a blind tag up by its plaintext), `:after`, `:up-to`,
  `:correlation-id`. At most `:max-events-per-read` events, in sequence
  order, and only those of the grant's owner when it has a scope. Each is
  an event as `events` gives it, with its payload rendered for the grant and
  `:blobs`. Throws ex-info with `:skilj/error` (`:grant-not-active`,
  `:unknown-event-type`, `:too-many-tags`, `:unrecognised-subject` ..) and
  `:skilj/code`."
  ([engine caller context] (query-events engine caller context {}))
  ([engine caller context opts] (caller-reads/query-events engine caller context opts)))

(defn count-events
  "How many events of `context` the caller's admin grant reaches - skilj's
  CountEvents. `opts`: `:event-types`, `:tags` and `:correlation-id`, as
  `query-events` takes them."
  ([engine caller context] (count-events engine caller context {}))
  ([engine caller context opts] (caller-reads/count-events engine caller context opts)))

(defn query-projection
  "A projection instance as the caller may read it - skilj's
  QueryProjection, as GraphQL's `projection` answers it:
  `{:state .. :as-of-sequence ..}`, the initial state for an instance
  nothing has folded into. The caller (as `query-events` names it) needs an
  active grant in `context`, at any level, holding the projection's
  required capability (else it is `:unknown-projection`), and with a scope,
  that owner's instance (`:grant-scope-mismatch`). A projection with a
  `:subject-key` is decrypted for a grant that can read sensitive fields
  or the Role that is the subject. `opts`: `:wait-for-sequence`, to wait
  (up to `:projection-query-wait-timeout-ms`) until the projection has
  folded that committed sequence."
  ([engine caller context projection-name]
   (query-projection engine caller context projection-name "" {}))
  ([engine caller context projection-name key]
   (query-projection engine caller context projection-name key {}))
  ([engine caller context projection-name key opts]
   (caller-reads/query-projection engine caller context projection-name key opts)))

(defn fetch-events
  "The events an event read token reads - skilj's FetchEvents, as
  `GET /v1/events` answers it. `credential` is the token's
  `<id>.<secret>`. `opts`: `:after` (a sequence, or a `:next-cursor`),
  `:up-to`, `:epoch`, `:correlation-id`, `:filters` (`{:field ..
  :operator .. :value ..}`, the operator `:greater-than` or
  `\"greater_than\"`). Returns `{:events .. :next-cursor .. :epoch ..
  :event-type ..}`: events of the token's type (of its owner, when it has a
  scope), sensitive fields as stored and private fields null."
  ([engine credential] (fetch-events engine credential {}))
  ([engine credential opts] (caller-reads/fetch-events engine credential opts)))

(defn consume-events
  "The next events after an event read token's server-side cursor -
  skilj's ConsumeEvents, as `GET /v1/events/consume` answers it. `opts`:
  `:mode` (`:auto-advance` or `:manual-ack`, needed the first time), and
  `:filters` as `fetch-events` takes them. Returns `{:events .. :epoch ..
  :event-type ..}`."
  ([engine credential] (consume-events engine credential {}))
  ([engine credential opts] (caller-reads/consume-events engine credential opts)))

(defn acknowledge-events!
  "Moves an event read token's manual-ack cursor to `sequence` - skilj's
  AcknowledgeEvents. `epoch`, when given, must be the current one."
  ([engine credential sequence] (acknowledge-events! engine credential sequence nil))
  ([engine credential sequence epoch] (caller-reads/acknowledge-events! engine credential sequence epoch)))

(defn search-used-tags
  "The values of tag `key` starting with `:prefix` that events of an event
  read token's type carry - skilj's SearchUsedTags: `[{:key .. :value ..}]`,
  in order, at most `:limit` (20 by default, never over 100)."
  ([engine credential key] (search-used-tags engine credential key {}))
  ([engine credential key opts] (caller-reads/search-used-tags engine credential key opts)))

(defn catch-up!
  "Catches up every declared async projection, building rebuild and snapshot
  now, and promotes each rebuild that is then caught up, rather than waiting
  for the worker."
  [engine]
  (doseq [[context {projs :projections}] (:contexts engine)
          p projs]
    (when-not (:sync p)
      (while (pos? (projections/catch-up! (:ds engine) context p))))
    (projections/advance-rebuild! (:ds engine) context p))
  (catch-up-snapshots! engine))

(defn catch-up-snapshots!
  "Brings every declared snapshot up to the latest committed event now,
  rather than waiting for the worker (see skilj.snapshots)."
  [engine]
  (doseq [[context {:keys [snapshots]}] (:contexts engine)
          :when (seq snapshots)]
    (while (pos? (snapshots/catch-up! (:ds engine) context snapshots)))))

(defn snapshot
  "The stored row of a declared snapshot for `tag-value` - `{:state ..
  :as-of-sequence .. :version .. :owner .. :updated-at ..}`, the state
  keywordized - or nil when nothing is stored for it. What the background
  catch-up has folded; a command reads it with the events since on top."
  [engine context snapshot-name tag-value]
  (let [snapshot (or (some #(when (= snapshot-name (:name %)) %) (:snapshots (context-def engine context)))
                     (throw (ex-info (str "snapshot " snapshot-name " isn't declared in " context)
                                     {:skilj/error :unknown-snapshot :snapshot snapshot-name})))]
    (some-> (snapshots/stored-row (:ds engine) context snapshot tag-value)
            (as-> row (-> row
                          (assoc :state (json/read-keywordized (:state-json row)))
                          (dissoc :state-json))))))

(defn run-scheduler!
  "Raises what came due for every declared scheduled event type now (or at
  the Instant `now`), rather than waiting for the worker: skilj's
  CreateSystemEvent and SkipMissedOccurrences. Returns the events written;
  throws what fails."
  ([engine] (run-scheduler! engine (java.time.Instant/now)))
  ([engine now]
   (scheduler/tick! (:ds engine) (:contexts engine) now
                    {:instance-id (:instance-id engine) :throw? true :key-service (:key-service engine) :blind-index (:blind-index engine) :payload-limits (:payload-limits engine)})))

(defn run-deadlines!
  "Runs the declared deadline schedules and cancels over the events they
  haven't seen, and fires every due deadline whose command this engine
  declares (see `skilj.deadlines`), rather than waiting for the worker.
  `now` (an Instant) is when deadlines are due. Throws what fails."
  ([engine] (run-deadlines! engine nil))
  ([engine now]
   (let [ds (:ds engine)
         declared (:contexts engine)
         schedules (for [[context {:keys [deadlines]}] declared d deadlines] [context d])
         schedule-of (into {} (map (fn [[context d]] [(:name d) [context d]])) schedules)
         cancels (for [[context {:keys [deadline-cancels]}] declared c deadline-cancels]
                   (let [[schedule-context schedule] (or (schedule-of (:deadline c))
                                                         (throw (ex-info (str "deadline cancel " (:name c) " names no declared"
                                                                              " deadline schedule " (:deadline c))
                                                                         {:skilj/error :invalid-config})))]
                     {:context context :cancel c :schedule schedule :schedule-context schedule-context}))]
     (doseq [[context d] schedules] (deadlines/catch-up-schedule! ds context d))
     (doseq [{:keys [context cancel] :as c} cancels] (deadlines/catch-up-cancel! ds context cancel c))
     (doseq [{context :name} (db/query ds ["SELECT name FROM bounded_contexts WHERE status = 'active' ORDER BY name"])]
       (deadlines/fire-due!
        ds context
        (fn [row deadline]
          (let [target (:target_bounded_context row)
                definition (get (by-name (:command-types (try (context-def engine target) (catch Exception _ nil))))
                                (:target_command_type row))]
            (when definition
              (commands/submit! ds target (:target_command_type row) nil definition
                                {:raw-payload (:payload row) :client-id "deadline"
                                 :correlation-id (:correlation_id row)
                                 :idempotency-key (str "skilj-deadline:" (:id row))
                                 :deadline deadline
                                 :instance-id (:instance-id engine)
                                 :sync-projections (by-name (filter :sync (:projections (context-def engine target))))
                                 :key-service (:key-service engine) :blind-index (:blind-index engine) :payload-limits (:payload-limits engine)}))))
        (for [{:keys [cancel schedule schedule-context] c :context} cancels :when (= context schedule-context)]
          {:name (:name cancel) :on (:on cancel) :schedule-name (:name schedule) :context c})
        (cond-> {:retry (or (:deadline-retry engine) deadlines/default-retry)}
          now (assoc :now (java.time.OffsetDateTime/ofInstant ^java.time.Instant now java.time.ZoneOffset/UTC))))))))

(defn run-master-keys!
  "One check of every master key's lifecycle now, as the worker runs it every
  `:check-interval`: versions recorded, a scheduled rotation, the rewrap,
  the retirement and unused keys' deletion (see skilj.master-keys)."
  [engine]
  (master-keys/tick! (:ds engine)
                     (or (:key-service engine)
                         (throw (ex-info "no :key-provider configured" {:skilj/error :encryption-master-key-not-configured})))
                     (:master-key-rotation engine)))

(defn run-retention!
  "Runs the retention sweeps now, rather than waiting for the worker: in
  every bounded context, deletes the idempotency keys and external message
  keys older than the engine's `:idempotency-key-retention`, and the
  deadlines resolved longer ago than its `:deadline-retention` (a retention
  that is nil is skipped). `now` defaults to the current instant. Returns
  `{:idempotency-keys n :resolved-deadlines n}`, the rows deleted."
  ([engine] (run-retention! engine (java.time.Instant/now)))
  ([engine now]
   (let [{:keys [idempotency-key-retention deadline-retention]} (:retention engine)]
     (cond-> {}
       idempotency-key-retention
       (assoc :idempotency-keys (retention/sweep! (:ds engine) :idempotency-keys
                                                  idempotency-key-retention now))
       deadline-retention
       (assoc :resolved-deadlines (retention/sweep! (:ds engine) :resolved-deadlines
                                                    deadline-retention now))))))

(defn run-routes!
  "Runs every declared cross-context route over the events it hasn't routed
  yet (see `skilj.routes`), rather than waiting for the worker. Throws what
  fails."
  [engine]
  (let [ds (:ds engine)]
    (doseq [[context {:keys [routes]}] (:contexts engine)
            r routes
            :let [r (update r :target-context #(or % context))]]
      (routes/catch-up!
       ds context r
       (fn [payload-json opts]
         (let [target (:target-context r)
               d (try (context-def engine target) (catch Exception _ nil))
               definition (get (by-name (:command-types d)) (:command-type r))]
           (when definition
             (commands/submit! ds target (:command-type r) nil definition
                               (merge opts {:raw-payload payload-json :instance-id (:instance-id engine)
                                            :sync-projections (by-name (filter :sync (:projections d)))
                                            :key-service (:key-service engine) :blind-index (:blind-index engine)
                                            :payload-limits (:payload-limits engine)})))))
       (or (:route-retry engine) deadlines/default-retry)))))

(defn projection-rebuilds
  "The projection's rebuilds: `{:pending .. :building ..}`, each nil or
  `{:schema :schema-version :sync :consumes :caught-up-to}`. A registration
  stages a pending one when a projection's definition changes in a way its
  content can't follow; see `rebuild-projection!`."
  [engine context projection-name]
  (projections/rebuilds (:ds engine) context projection-name))

(defn rebuild-projection!
  "Starts the projection's pending rebuild (skilj's RebuildProjection): it
  replays the bounded context's stream under the staged definition in the
  background, and is promoted to be the live projection once it is caught
  up. Until then the projection answers as before, from its live content.
  Starting it again while it builds restarts it. Throws ex-info with
  `:skilj/error :no-projection-rebuild-staged` when nothing is pending.
  In-process, so without access checks."
  [engine context projection-name]
  (projections/rebuild! (:ds engine) context projection-name))

(defn discard-projection-rebuild!
  "Drops the projection's pending rebuild (skilj's DiscardProjectionRebuild);
  the live projection keeps its definition. While this instance declares a
  schema other than the live one, its live fold stays paused. Throws ex-info
  with `:skilj/error :no-projection-rebuild-staged` when nothing is pending.
  In-process, so without access checks."
  [engine context projection-name]
  (projections/discard-rebuild! (:ds engine) context projection-name))

(defn create-external-event-token!
  "Mints a token that submits external events of `event-type` - skilj's
  CreateExternalEventToken. `opts`: `:scope`. Returns the token with its
  `:credential` (`<id>.<secret>`), shown only now. In-process, so acting as
  an unscoped admin of the context."
  ([engine context event-type] (create-external-event-token! engine context event-type {}))
  ([engine context event-type opts]
   (tokens/create! (:ds engine) context :external-event event-type opts)))

(defn create-direct-creation-token!
  "Mints a token that creates events of `event-type` directly - skilj's
  CreateDirectCreationToken. As `create-external-event-token!`."
  ([engine context event-type] (create-direct-creation-token! engine context event-type {}))
  ([engine context event-type opts]
   (tokens/create! (:ds engine) context :direct-creation event-type opts)))

(defn create-command-token!
  "Mints a token that triggers commands of `command-type` - skilj's
  CreateCommandToken. As `create-external-event-token!`."
  ([engine context command-type] (create-command-token! engine context command-type {}))
  ([engine context command-type opts]
   (tokens/create! (:ds engine) context :command command-type opts)))

(defn create-event-read-token!
  "Mints a token that reads events of `event-type` - skilj's
  CreateEventReadToken. `opts`: `:scope`, and `:start-from` (`:beginning`,
  the default, `:latest`, `:at-sequence` with `:start-at-sequence`, or
  `:at-time` with `:start-at-time`). As `create-external-event-token!`."
  ([engine context event-type] (create-event-read-token! engine context event-type {}))
  ([engine context event-type opts]
   (tokens/create! (:ds engine) context :event-read event-type opts)))

(defn- adapter-opts [engine credential]
  (let [context (:bounded-context (tokens/authenticate (:ds engine) credential))]
    {:instance-id (:instance-id engine)
     :key-service (:key-service engine) :blind-index (:blind-index engine) :payload-limits (:payload-limits engine)
     :max-items-per-batch (:max-items-per-batch engine)
     :sync-projections (by-name (filter :sync (get-in engine [:contexts context :projections])))}))

(defn submit-external-event!
  "Creates an event through an external event token - skilj's
  CreateExternalEvent. `credential` is the token's `<id>.<secret>`, and its
  event type is the event's. `item`: `:payload`, `:source-content` (the
  message as the source sent it), and optionally `:source-context`,
  `:correlation-id`, `:causation-id`, and `:dedupe {:partition-key ..
  :sequence ..}` or `:idempotency-key` to recognise a redelivery.

  Returns `{:outcome :created :event ..}` or `{:outcome :redelivered
  :sequence ..}`. Throws ex-info with `:skilj/error` when refused."
  [engine credential item]
  (adapters/create! (:ds engine) credential :external-event item (adapter-opts engine credential)))

(defn submit-external-events!
  "Creates several external events through one token - skilj's
  CreateExternalEventBatch. Each item, as `submit-external-event!` takes it,
  gets the outcome it would get alone right after the one before; one
  outcome per item, in order, a failed one `{:outcome :failed :error ..
  :message ..}`. `opts`: `:stop-at-first-failure` answers every item after
  a failure `{:outcome :not-processed}`. More than `:max-items-per-batch`
  items are refused whole (`:too-many-items`)."
  ([engine credential items] (submit-external-events! engine credential items {}))
  ([engine credential items opts]
   (adapters/create-batch! (:ds engine) credential items
                           (merge (adapter-opts engine credential) opts))))

(defn create-direct-event!
  "Creates an event through a direct creation token - skilj's
  CreateDirectEvent. `item`: `:payload`, and optionally `:correlation-id`
  and `:causation-id`. Returns `{:outcome :created :event ..}`; throws
  ex-info with `:skilj/error` when refused."
  [engine credential item]
  (adapters/create! (:ds engine) credential :direct-creation
                    (select-keys item [:payload :correlation-id :causation-id])
                    (adapter-opts engine credential)))

(defn revoke-token!
  "Revokes the active token `id` - skilj's RevokeToken. Throws with
  `:unknown-token` or `:token-not-active`."
  [engine id]
  (tokens/revoke! (:ds engine) id))

(defn token
  "The token `id`, without its secret, or nil."
  [engine id]
  (tokens/token (:ds engine) id))

(defn tokens
  "Every token of `context`, without secrets."
  [engine context]
  (tokens/tokens (:ds engine) context))

(defn subscribe!
  "Calls `(handler event)` for every event of `context`, in order, on the
  worker thread - events written by any instance, Rust or Clojure. `:from`
  is `:beginning`, `:latest` (default) or a sequence to start after. Returns
  a function that unsubscribes.

  With `:as` a caller (as `query-events` names it), it is that caller's
  subscription - skilj's CreateAllEventsSubscription, or with `:event-type`
  CreateEventTypeSubscription, as GraphQL's `allEvents` and `eventsByType`
  check them: an active grant in `context` at any level, the types known, a
  `:from` sequence already committed (and `:epoch`, when given, the current
  one), the bounded context active and the `:filters` (as `fetch-events`
  takes them, with `:event-type` only) valid for the type, else it throws. `:event-types` narrows
  `allEvents`. Each event is handed over as `query-events` renders it, for
  the grant of the moment, and only those of the grant's owner when it has
  a scope. Once the grant is gone, or a `:jwt` caller's JWT has expired (as
  skilj closes a websocket connection then), the subscription ends, calling
  `(on-end exception)` when `:on-end` is given."
  ([engine context handler] (subscribe! engine context handler {}))
  ([engine context handler {:keys [from on-end] :or {from :latest} :as opts}]
   (when-not (:stop-worker engine)
     (throw (ex-info "subscriptions need the background worker" {:skilj/error :no-worker})))
   (let [id (ids/token-id)
         {:keys [view] start :position} (when-let [caller (:as opts)]
                                          (caller-reads/subscription engine caller context opts))
         position (atom (cond
                          view start
                          (= :beginning from) -1
                          (= :latest from) (events/latest-sequence (:ds engine) context)
                          :else (long from)))]
     (swap! (:subscriptions engine) assoc id (cond-> {:context context :handler handler :position position}
                                               view (assoc :view view :on-end on-end)))
     (fn [] (swap! (:subscriptions engine) dissoc id)))))

(defn rest-handler
  "skilj's REST surface (the routes under `/v1` skilj-rest serves) for this
  engine, as a function from a request map `{:method :path :query :headers
  :body}` to a response map `{:status :headers :body}` - mount it in any web
  server. See `skilj.rest`."
  [engine]
  (rest/handler engine))

(defn start-rest-server!
  "Serves the REST surface on http-kit - and, with an identity provider,
  GraphQL on `/graphql`: queries and mutations over `POST`, subscriptions
  over a WebSocket; with `:agent-endpoint`, the agent endpoint on `/v1/mcp`.
  `opts`: `:port` (0, the default, picks a free one), `:host`, `:threads`. Returns `{:port .. :stop (fn [])}`."
  ([engine] (start-rest-server! engine {}))
  ([engine opts] (rest/start-server! engine opts)))

(defn forget-subject!
  "Forgets a subject - skilj's ForgetSubject: destroys the data key its
  sensitive fields are encrypted under, so no instance can read them again,
  after erasing its unencrypted copies (parked deliveries naming it are
  deleted, pending deadlines and command proposals forgotten, its blobs
  deleted, and blind tags erased with it removed from its events and
  commands; see `skilj.erasure`). Throws `:no-encryption-key` when it has
  none. In-process, so without access checks."
  [engine context subject-key subject-value]
  (erasure/forget! (:ds engine) context subject-key subject-value)
  nil)

(defn upload-blob!
  "Uploads a blob to `context` - skilj's UploadBlob, in-process, so without
  access checks - and returns the reference a payload carries in a declared
  blob field: `{\"$blob\" id \"sha256\" .. \"size\" .. \"media_type\" ..}`.
  `bytes` is an InputStream, a byte array or a string. `opts`:
  `:subject-key` and `:subject-value`, to encrypt the bytes under that
  subject's data key (the field declaring them names the same subject).
  Upload first, append second: a blob nothing references is collected after
  the engine's `:blob-orphan-grace`."
  ([engine context media-type bytes] (upload-blob! engine context media-type bytes {}))
  ([engine context media-type bytes {:keys [subject-key subject-value]}]
   (when-not (= (nil? subject-key) (nil? subject-value))
     (throw (ex-info "subject-key and subject-value go together" {:skilj/error :invalid-request})))
   (when-not (= "active" (:status (db/query-one (:ds engine) ["SELECT status FROM bounded_contexts WHERE name = ?" context])))
     (throw (ex-info (str "bounded context " context " is archived or doesn't exist")
                     {:skilj/error :bounded-context-archived :bounded-context context})))
   (blobs/upload! (:ds engine) (:blob-store engine) context media-type bytes
                  {:max-bytes (:max-blob-bytes engine) :subject-key subject-key :subject-value subject-value
                   :key-service (:key-service engine)})))

(defn read-blob
  "A blob's bytes - skilj's ReadBlob: `{:reference .. :stream InputStream}`,
  the bytes checked against the reference as they are read (an IOException
  at the end when they don't match), or nil when there is no such blob, it
  was deleted or its subject forgotten. Close the stream.

  Without `opts`, in-process and so without access checks. With `:as` a
  caller (as `query-events` names it) or `:credential` an event read
  token's, decided as skilj-rest's `GET /v1/blobs/{boundedContext}/{id}`
  decides it, a refusal answered as absence (nil): a Role's grant must show
  the blob in some event referencing it (or, for an admin grant, a command),
  as rendered for the grant, and for a blob with a subject the grant must
  read that subject's sensitive fields; a token's, in an event of its own
  type with private fields null, never one with a subject. An unknown Role
  or credential, or a token of another kind, throws."
  ([engine context id]
   (blobs/read-blob (:ds engine) (:blob-store engine) context id (:key-service engine)))
  ([engine context id opts]
   (caller-reads/read-blob engine context id opts)))

(defn collect-blobs!
  "Runs one blob collection pass now, rather than waiting for the worker:
  in every bounded context, pins whose holder is gone are dropped, pending
  blobs past the engine's `:blob-orphan-grace` that nothing holds are
  deleted, and deleted blobs' bytes removed from the store, as are those a
  deleted bounded context left behind."
  [engine]
  (blobs/collect-all! (:ds engine) (:blob-store engine) (:blob-orphan-grace engine)))

(defn reveal
  "An event (or any `{:event-type :payload-json}` of the context) with its
  sensitive fields decrypted, where their subjects' keys still exist; a
  field whose subject was forgotten throws `:encryption-key-not-active`.
  In-process, so without access checks."
  [engine context {:keys [event-type payload-json] :as event}]
  (let [ks (or (:key-service engine)
               (throw (ex-info "no :key-provider configured" {:skilj/error :encryption-master-key-not-configured})))
        fields (enc/sensitive-fields (:sensitive_fields (get (registry/event-types (:ds engine) context [event-type])
                                                             event-type)))
        text (json/write-str (enc/reveal fields (json/read-str payload-json)
                                         (fn [k v] (enc/active-data-key ks (:ds engine) context k v))))]
    (assoc event :payload-json text :payload (json/read-keywordized text))))

;; Secrets (docs/architecture.md §211): rotatable credentials only a granted
;; adapter fetches. See `skilj.secrets`.

(def secret-value
  "`(secret-value \"plaintext\")`: a secret's value, to store with
  `put-secret-value!`. Prints as `#<SecretValue>`; `expose` gives its text,
  and closing it overwrites the characters it holds."
  secrets/secret-value)

(def expose
  "The text of a `SecretValue`: the one deliberate way to it."
  secrets/expose)

(def put-secret-value!
  "`(put-secret-value! app ctx name value)`, or with `{:expires-at ..}`:
  stores the next version of a secret, rotating the one before it and
  destroying its data key, and returns the new version's metadata.
  In-process, so without access checks."
  secrets/put-secret-value!)

(def fetch-secret-value!
  "`(fetch-secret-value! app ctx name role-id)`: the secret's active value as
  a `SecretValue`, for a Role granted it (`:secret-access-not-granted`
  otherwise, checked first), recorded on the version as its last read."
  secrets/fetch-secret-value!)

(def revoke-secret!
  "`(revoke-secret! app ctx name)`: ends the secret's active version for good,
  destroying its data key. In-process, so without access checks."
  secrets/revoke-secret!)

(def grant-secret-access!
  "`(grant-secret-access! app ctx name role-id)`: lets the Role fetch the
  secret. In-process, so without access checks."
  secrets/grant-secret-access!)

(def revoke-secret-access!
  "`(revoke-secret-access! app ctx name role-id)`: ends the Role's grants for
  the secret; returns how many."
  secrets/revoke-secret-access!)

(def active-secret
  "`(active-secret app ctx name)`: the secret's active version, as metadata
  without its value, or nil."
  secrets/active-secret)

(def active-secrets
  "`(active-secrets app ctx)`: every secret of the context with an active
  version, as metadata without values, by name."
  secrets/active-secrets)

(def secret-needs-refresh?
  "`(secret-needs-refresh? secret now lead-time)`: whether an active version
  expires within `lead-time` (a java.time.Duration) of `now`."
  secrets/secret-needs-refresh?)
