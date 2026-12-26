(ns skilj.caller-reads
  "Reading in process as a caller, with the checks skilj's surfaces make.
  skilj has no in-process reads: it serves reads over GraphQL and REST
  only. These answer what those surfaces answer, through the same code, as
  Clojure data and `:skilj/error` refusals.

  As a Role, through its RoleAccessMapping in the bounded context, as
  skilj-graphql checks and renders: QueryEvents and CountEvents (an admin
  grant), QueryProjection (any grant) and the event subscriptions
  (CreateAllEventsSubscription and CreateEventTypeSubscription). A caller
  names its Role:

    {:role-id \"...\"}           the Role's id
    {:external-subject \"...\"}  the subject a verified JWT names
    {:jwt \"...\"}               a JWT, verified with the engine's :identity-provider

  The Role is looked up at each read, so a revoked Role or grant is refused
  at once.

  With an event read token's credential (`<id>.<secret>`), as skilj-rest's
  `/v1/events` routes check and answer: FetchEvents, ConsumeEvents,
  AcknowledgeEvents and SearchUsedTags.

  An event is the map `skilj.core/events` gives, with its payload as the
  caller may see it: sensitive fields decrypted only where the grant may
  read them, private fields null unless the caller is entitled, the
  `:source-content` of an external event of a type with sensitive or private
  fields `[redacted]`, and `:blobs` listing the references the payload
  shows. A token reads sensitive fields as stored and private fields null."
  (:require [clojure.string :as str]
            [skilj.access :as access]
            [skilj.blobs :as blobs]
            [skilj.db :as db]
            [skilj.errors :as errors]
            [skilj.events :as events]
            [skilj.filters :as filters]
            [skilj.graphql :as g]
            [skilj.graphql.resolvers :as r]
            [skilj.graphql.subscriptions :as subs]
            [skilj.json :as json]
            [skilj.reads :as reads]
            [skilj.rest :as rest]
            [skilj.tokens :as tokens]))

(defn- fail
  "Throws a refusal worded here, whose message `refusal` keeps."
  [error msg & [data]]
  (throw (ex-info msg (assoc data :skilj/error error ::worded true))))

(defn- not-found-keyword
  "skilj's `<Entity>_not_found` as skilj-clj's `:unknown-<entity>`:
  `EventType_not_found` -> `:unknown-event-type`."
  [code]
  (when-let [[_ entity] (re-matches #"([A-Z][A-Za-z]*)_not_found" code)]
    (keyword (str "unknown-" (str/lower-case (str/replace entity #"(?<=[a-z])(?=[A-Z])" "-"))))))

(defn- refusal
  "The ex-info a refusal is rethrown as: `:skilj/error` (the code's
  keyword), `:skilj/code` (skilj's code) and skilj's message, as the GraphQL
  and REST surfaces word it."
  [^clojure.lang.ExceptionInfo e]
  (let [data (ex-data e)]
    (cond
      (::g/code data)
      (let [code (::g/code data)]
        (ex-info (::g/message data) {:skilj/error (or (not-found-keyword code) (errors/code-keyword code))
                                     :skilj/code code}
                 e))

      (:skilj/error data)
      (let [[_ code message] (rest/core-error e)]
        (ex-info (if (::worded data) (.getMessage e) message) (assoc (dissoc data ::worded) :skilj/code code) e))

      :else e)))

(defmacro ^:private refusing
  "Runs `body`, rethrowing a refusal as `refusal` words it."
  [& body]
  `(try ~@body
        (catch clojure.lang.ExceptionInfo e# (throw (refusal e#)))))

;; --- the caller ----------------------------------------------------------------------

(defn- role!
  "The active Role `caller` names."
  [engine {:keys [role-id external-subject jwt] :as caller}]
  (let [ds (:ds engine)
        role (cond
               jwt (access/role-for-jwt ds (or (:identity-provider engine)
                                               (fail :identity-provider-not-configured
                                                     "a caller's :jwt needs the engine's :identity-provider"))
                                        jwt)
               role-id (access/role ds role-id)
               external-subject (access/active-role-of-subject ds external-subject)
               :else (fail :invalid-request (str "a caller is {:role-id ..}, {:external-subject ..} or {:jwt ..}, not "
                                                 (pr-str caller))))]
    (if (= :active (:status role))
      role
      (fail :unrecognised-subject "no active Role matches this caller"))))

(defn- ctx-of
  "What skilj-clj's GraphQL resolvers are handed, for the caller."
  [engine caller]
  {:engine engine :caller (role! engine caller)})

;; --- events as the caller sees them --------------------------------------------------

(defn- present
  "The event `e` as the caller gets it: `rendered` its payload as the
  caller may see it, and `prot` its type's `{:sensitive .. :private ..}`."
  [e rendered prot]
  (cond-> (assoc e :payload-json rendered :payload (some-> rendered json/read-keywordized)
                 :blobs (vec (blobs/rendered-refs rendered)))
    (and (get-in e [:origin :source-content]) (or (seq (:sensitive prot)) (seq (:private prot))))
    (assoc-in [:origin :source-content] "[redacted]")))

(defn- tag-inputs
  "In-process tags, `{:key .. :value ..}` with `:plaintext true` to look a
  blind tag up by its plaintext, as GraphQL's TagInput."
  [tags]
  (when tags
    (mapv (fn [{:keys [key value plaintext]}] {"key" key "value" value "plaintext" (boolean plaintext)}) tags)))

(defn query-events
  "skilj's QueryEvents as the caller: see `skilj.core/query-events`."
  [engine caller context {:keys [event-types tags after up-to correlation-id]}]
  (refusing
   (let [ctx (ctx-of engine caller)
         pairs (r/queried-events ctx context {:types (vec event-types) :tags (tag-inputs tags) :after after
                                              :up-to up-to :correlation-id correlation-id})
         full (into {} (map (juxt :sequence identity))
                    (events/by-sequences (:ds engine) context (map (comp :sequence first) pairs)))]
     (mapv (fn [[row rendered]] (present (full (:sequence row)) rendered (:protections row))) pairs))))

(defn count-events
  "skilj's CountEvents as the caller: see `skilj.core/count-events`."
  [engine caller context {:keys [event-types tags correlation-id]}]
  (refusing
   (r/counted-events (ctx-of engine caller) context
                     {:types (vec event-types) :tags (tag-inputs tags) :correlation-id correlation-id})))

;; --- projections ---------------------------------------------------------------------

(defn query-projection
  "skilj's QueryProjection as the caller: see `skilj.core/query-projection`."
  [engine caller context projection key {:keys [wait-for-sequence]}]
  (refusing
   (let [ctx (ctx-of engine caller)
         gr (r/read-grant! ctx context)
         instance (r/fetch-projection ctx gr context projection (str (or key "")) wait-for-sequence)]
     {:state (json/read-keywordized (json/write-str (get instance "__state")))
      :as-of-sequence (get instance "__asOfSequence")})))

;; --- subscriptions -------------------------------------------------------------------

(defn- filter-of
  "An in-process filter, `{:field .. :operator .. :value ..}`, its operator
  a keyword (`:greater-than`) or skilj's name (`\"greater_than\"`)."
  [{:keys [field operator value]}]
  {:field field
   :operator (if (keyword? operator) operator (get filters/operators operator operator))
   :value (if (string? value) value (str value))})

(defn- grant-ended []
  (ex-info "this RoleAccessMapping is not active"
           {:skilj/error :grant-not-active :skilj/code "grant_not_active" :skilj/subscription-ended true}))

(defn- credential-expired
  "What a read with the expired JWT would now be refused with."
  []
  (ex-info "the presented JWT failed verification: ExpiredSignature"
           {:skilj/error :jwt-verification-failed :skilj/code "jwt_verification_failed" :skilj/subscription-ended true}))

(defn subscription
  "A caller's subscription to `context`, checked as skilj-graphql checks
  `allEvents` (or, with `:event-type`, `eventsByType`) when it is
  subscribed to, in that order: `{:position .. :view ..}` for the worker
  (see `skilj.worker`). Each batch reads the grant again, and the
  subscription ends once it is gone, or, for a `:jwt` caller, once the JWT
  has expired, as skilj closes a websocket connection then."
  [engine caller context {:keys [from epoch event-types event-type filters]}]
  (refusing
   (when (and (seq filters) (not event-type))
     (fail :invalid-request ":filters need an :event-type, as eventsByType takes them and allEvents doesn't"))
   (let [ctx (ctx-of engine caller)
         valid-until (:valid-until (:caller ctx))
         ds (:ds engine)
         _ (r/read-grant! ctx context)
         row (when event-type
               (or (r/event-type-row ds context event-type) (throw (r/not-found "EventType" event-type))))
         types (when-not event-type (vec (distinct event-types)))
         _ (doseq [t types]
             (when-not (r/event-type-row ds context t) (throw (r/not-found "EventType" t))))
         filters (mapv filter-of filters)
         start (subs/start-position ctx context (case from (nil :latest) nil :beginning -1 (long from)) epoch)
         _ (subs/active-context! ctx context)
         _ (when (and row (not (filters/valid? (:schema row) filters)))
             (throw (ex-info "filter" {:skilj/error :invalid-filter})))
         selects? (if row
                    (fn [e] (and (= event-type (:event-type e)) (filters/matches? (:payload-json e) filters)))
                    (let [types (set types)] (fn [e] (or (empty? types) (contains? types (:event-type e))))))]
     {:position start
      :view (fn [batch]
              (when (and valid-until (> (quot (System/currentTimeMillis) 1000) valid-until))
                (throw (credential-expired)))
              (let [gr (or (r/read-grant-of ctx context) (throw (grant-ended)))
                    shown (into {} (map (fn [[e rendered p]] [(:sequence e) (present e rendered p)]))
                                (subs/shown-events ctx context gr (filter selects? batch)))]
                (mapv (fn [e] [e (shown (:sequence e))]) batch)))})))

;; --- event read tokens ---------------------------------------------------------------

(defn- event-read-token!
  "The event read token `credential` authenticates as: active, and of that
  kind."
  [engine credential]
  (let [token (or (tokens/authenticate (:ds engine) credential)
                  (fail :invalid-credential "the credential doesn't name an access token"))]
    (when-not (= :event-read (:kind token))
      (fail :wrong-token-kind (str "access token " (:id token) " is a " (name (:kind token))
                                   " token, not an event read token")
            {:token (:id token)}))
    (when-not (= :active (:status token))
      (fail :token-not-active (str "access token " (:id token) " is revoked") {:token (:id token)}))
    token))

(defn- token-events
  "The events a token read, `:source-content` `[redacted]` as for a caller:
  a token can't read sensitive fields, and its private fields are null."
  [engine token evs]
  (let [prot (r/event-type-protections (:ds engine) (:bounded-context token))]
    (mapv (fn [e] (present e (:payload-json e) (prot (:event-type e)))) evs)))

(defn- position
  "An `:after`: a sequence, or a `:next-cursor` (`<sequence>@<epoch>`), as
  `[sequence epoch]`, split at the first `@` and refused as
  `GET /v1/events` refuses its `after`."
  [after]
  (cond
    (nil? after) nil
    (integer? after) [(long after) nil]
    (string? after) (let [[_ sequence epoch] (re-matches #"(?s)([^@]*)(?:@(.*))?" after)
                          n (when (re-matches #"[+-]?\d+" sequence) (parse-long sequence))]
                      (cond
                        (nil? n) (fail :invalid-request (str "after " (pr-str after) " is not a cursor - pass a"
                                                             " :next-cursor a fetch returned, or a sequence"))
                        (= "" epoch) (fail :invalid-request (str "after " (pr-str after) " names no epoch after its '@'"))
                        :else [n epoch]))
    :else (fail :invalid-request (str "after " (pr-str after) " is not a cursor"))))

(defn- max-events [engine] (:max-events-per-read engine reads/default-max-events-per-read))

(defn fetch-events
  "skilj's FetchEvents with an event read token: see `skilj.core/fetch-events`."
  [engine credential {:keys [filters after epoch up-to correlation-id]}]
  (refusing
   (let [token (event-read-token! engine credential)
         [after cursor-epoch] (position after)
         result (reads/fetch (:ds engine) token {:filters (mapv filter-of filters) :after after :cursor-epoch cursor-epoch
                                                 :epoch epoch :up-to up-to :correlation-id correlation-id
                                                 :max (max-events engine)})]
     {:events (token-events engine token (:events result))
      :next-cursor (:next-cursor result)
      :epoch (:epoch result)
      :event-type (:name (:event-type result))})))

(defn consume-events
  "skilj's ConsumeEvents with an event read token: see
  `skilj.core/consume-events`."
  [engine credential {:keys [mode filters]}]
  (refusing
   (let [token (event-read-token! engine credential)
         _ (when-not (contains? #{nil :auto-advance :manual-ack} mode)
             (fail :invalid-request (str "mode is :auto-advance or :manual-ack, not " (pr-str mode))))
         result (reads/consume (:ds engine) token {:mode mode :filters (mapv filter-of filters) :max (max-events engine)
                                                   :lease (:read-cursor-checkout-lease engine reads/default-checkout-lease)})]
     {:events (token-events engine token (:events result))
      :epoch (:epoch result)
      :event-type (:name (:event-type result))})))

(defn acknowledge-events!
  "skilj's AcknowledgeEvents with an event read token: see
  `skilj.core/acknowledge-events!`."
  [engine credential sequence epoch]
  (refusing
   (reads/acknowledge (:ds engine) (event-read-token! engine credential) sequence epoch)
   nil))

;; --- blobs ---------------------------------------------------------------------------

(defn read-blob
  "skilj's ReadBlob for a caller (`:as`) or an event read token
  (`:credential`), decided as `GET /v1/blobs/{boundedContext}/{id}` decides
  it: see `skilj.core/read-blob`."
  [engine context id {caller :as credential :credential}]
  (refusing
   (let [ds (:ds engine)
         _ (when-not (or caller credential)
             (fail :invalid-request "a blob is read as a caller (:as) or with a :credential"))
         ;; In the route's order: the Role first, then the bounded context,
         ;; then the token.
         role (when caller (role! engine caller))
         known? (db/query-one ds ["SELECT 1 FROM bounded_contexts WHERE name = ?" context])
         readable? (cond
                     (not known?) false

                     role
                     (when-let [gr (access/grant ds (:id role) context)]
                       (rest/blob-readable-by-grant? engine context id gr role))

                     credential
                     (let [token (or (tokens/authenticate ds credential)
                                     (fail :invalid-credential "the credential doesn't name an access token"))]
                       (when-not (= :event-read (:kind token))
                         (fail :wrong-token-kind (str "access token " (:id token) " is a " (name (:kind token))
                                                      " token, not an event read token")
                               {:token (:id token)}))
                       (and (= :active (:status token)) (= context (:bounded-context token))
                            (rest/blob-readable-by-token? engine context id token))))]
     (when readable?
       (blobs/read-blob ds (:blob-store engine) context id (:key-service engine))))))

(defn search-used-tags
  "skilj's SearchUsedTags with an event read token: see
  `skilj.core/search-used-tags`."
  [engine credential key {:keys [prefix limit] :or {prefix "" limit 20}}]
  (refusing
   (let [token (event-read-token! engine credential)]
     (reads/read-type (:ds engine) token [])
     (when-not (and (integer? limit) (not (neg? limit)))
       (fail :invalid-request "limit must be a non-negative integer"))
     (reads/search-used-tags (:ds engine) token key prefix (min limit (max-events engine) 100)))))
