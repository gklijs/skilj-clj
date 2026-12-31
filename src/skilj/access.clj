(ns skilj.access
  "Roles and their access - skilj's AccessManagement: the rows skilj (Rust)
  keeps in `roles` and `role_access_mappings`, and the access trail it
  records in the admin bounded context.

  A Role is an identity from a trusted identity provider (its
  `external_subject`), optionally a superadmin. A grant (role access
  mapping) gives a Role a level - read, write or admin - in one bounded
  context, whether it may read sensitive fields, an optional owner scope,
  capabilities, and for an admin the capabilities it may delegate. Every
  change to a grant is recorded as an event in the `admin` bounded context,
  in the same transaction, as skilj records it.

  The first superadmin is created with a bootstrap secret the engine prints
  at startup while none exists. Callers authenticate with a JWT their
  identity provider signed, verified here against its JWKS."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.tools.logging :as log]
            [jsonista.core :as jsonista]
            [next.jdbc :as jdbc]
            [skilj.context :as context]
            [skilj.db :as db]
            [skilj.events :as events]
            [skilj.ids :as ids]
            [skilj.json :as json])
  (:import (com.fasterxml.jackson.databind DeserializationFeature ObjectMapper)
           (java.io ByteArrayOutputStream)
           (java.math BigInteger)
           (java.net URI)
           (java.net.http HttpClient HttpRequest HttpResponse HttpResponse$BodyHandler HttpResponse$BodySubscriber HttpResponse$ResponseInfo HttpTimeoutException)
           (java.nio ByteBuffer)
           (java.nio.charset StandardCharsets)
           (java.security AlgorithmParameters KeyFactory MessageDigest PublicKey Signature)
           (java.security.interfaces ECPublicKey RSAPublicKey)
           (java.security.spec ECGenParameterSpec ECParameterSpec ECPoint ECPublicKeySpec RSAPublicKeySpec)
           (java.time Duration)
           (java.util Base64 List)
           (java.util.concurrent CompletableFuture ExecutionException Flow$Subscription TimeUnit TimeoutException)))

(def admin-context "skilj's admin bounded context." "admin")

(def max-capabilities "skilj's `config.max_capabilities_per_grant`." 16)

(defn- fail [error msg & [data]]
  (throw (ex-info msg (assoc data :skilj/error error))))

;; --- the admin context and the access trail -------------------------------------

(defn- admin-event-types []
  (->> (slurp (io/resource "skilj/admin_event_types.tsv") :encoding "UTF-8")
       str/split-lines
       (remove #(or (str/blank? %) (str/starts-with? % "#")))
       (map #(str/split % #"\t"))))

(defn- widen-origin-kind!
  "skilj's `ensure_admin_events_origin_kind`: the admin context's events may
  have origin `skilj_recorded`."
  [ds]
  (jdbc/with-transaction [tx ds]
    (db/query-one tx ["SELECT pg_advisory_xact_lock(hashtext('skilj_admin_events_origin_kind')) AS l"])
    (when-let [{:keys [conname def]} (db/query-one tx ["SELECT conname::text AS conname, pg_get_constraintdef(oid) AS def
                                                        FROM pg_constraint WHERE conrelid = 'bc_admin.events'::regclass
                                                        AND contype = 'c' AND pg_get_constraintdef(oid) LIKE '%origin_kind%'"])]
      (when-not (and def (str/includes? def "skilj_recorded"))
        (db/execute! tx [(str "ALTER TABLE bc_admin.events DROP CONSTRAINT \"" (str/replace conname "\"" "\"\"") "\"")])
        (db/execute! tx [(str "ALTER TABLE bc_admin.events ADD CONSTRAINT events_origin_kind_check CHECK ("
                              "origin_kind IN ('external_triggered', 'directly_created', 'command_triggered', "
                              "'system_triggered', 'skilj_recorded'))")])))))

(defn- register-admin-event-types!
  "skilj's `register_access_event_types` and `register_master_key_event_types`:
  each type registered, or registered again when its schema differs."
  [ds]
  (doseq [[name schema mappings] (admin-event-types)]
    (let [current (db/query-one ds ["SELECT schema FROM bc_admin.event_types WHERE name = ?" name])]
      (when-not (and current (= (json/read-str (:schema current)) (json/read-str schema)))
        (db/execute! ds ["INSERT INTO bc_admin.event_types (name, schema, schema_version, tag_mappings,
                          external_creation_allowed, direct_creation_allowed, system_triggered_allowed,
                          event_read_allowed) VALUES (?, ?, 1, ?::jsonb, false, false, false, false)
                          ON CONFLICT (name) DO UPDATE SET schema = EXCLUDED.schema, tag_mappings = EXCLUDED.tag_mappings"
                         name schema mappings])))))

(defn record!
  "Records an access change in the admin context, in `tx` - skilj's
  `record_access_event`: an event of type `kind` (\"AccessGranted\", ..)
  whose payload is `details` with the role, bounded context and actor, tagged
  role and bounded_context, origin `skilj_recorded`, client \"system\"."
  [tx kind role-id bounded-context actor-role-id details]
  (let [sequence (inc (:next_value (db/query-one tx ["SELECT next_value FROM bc_admin.sequence FOR UPDATE"])))
        payload (json/write-str (assoc details "role_id" role-id "bounded_context" bounded-context
                                       "actor_role_id" actor-role-id))]
    (db/execute! tx ["UPDATE bc_admin.sequence SET next_value = ?" sequence])
    (events/insert-event! tx admin-context
                          {:sequence sequence :event-type kind :payload-json payload
                           :tags [{:key "role" :value role-id} {:key "bounded_context" :value bounded-context}]
                           :metadata {:type kind :version 1 :client-id "system" :created-at (.toInstant (ids/now))
                                      :correlation-id (ids/token-id) :causation-id nil}
                           :origin {:kind "skilj_recorded"}})
    sequence))

(defn- grant-details [{:keys [level can-read-sensitive scope capabilities delegable]}]
  {"level" (name level) "can_read_sensitive" (boolean can-read-sensitive) "scope" scope
   "capabilities" (vec (sort capabilities)) "delegable" (vec (sort delegable))})

(defn history-held?
  "Whether the recorded history of a grant ends with it held - skilj's
  `fold_access_events(..).held`."
  [connectable role-id bounded-context]
  (reduce (fn [held {:keys [event_type_name]}]
            (case event_type_name
              ("AccessGranted" "AccessBaselined") true
              "AccessRevoked" false
              held))
          false
          (db/query connectable ["SELECT event_type_name FROM bc_admin.events e
                                  WHERE e.tags @> jsonb_build_array(jsonb_build_object('key', 'role', 'value', ?::text),
                                                                    jsonb_build_object('key', 'bounded_context', 'value', ?::text))
                                  ORDER BY sequence" role-id bounded-context])))

(declare row->grant)

(defn- baseline!
  "skilj's `baseline_access_events`: an AccessBaselined event for each
  active grant whose recorded history doesn't end with it held."
  [ds]
  (count
   (filter true?
           (for [{:keys [role_id bounded_context]} (db/query ds ["SELECT role_id, bounded_context FROM role_access_mappings
                                                                  WHERE status = 'active'"])]
             (jdbc/with-transaction [tx ds]
               (when-let [row (db/query-one tx ["SELECT * FROM role_access_mappings WHERE role_id = ? AND bounded_context = ?
                                                 AND status = 'active' FOR UPDATE" role_id bounded_context])]
                 (db/query-one tx ["SELECT next_value FROM bc_admin.sequence FOR UPDATE"])
                 (when-not (history-held? tx role_id bounded_context)
                   (record! tx "AccessBaselined" role_id bounded_context nil (grant-details (row->grant row)))
                   true)))))))

(defn ensure-admin-context!
  "skilj's `ensure_admin_bounded_context`: the admin bounded context,
  created when it doesn't exist yet. An existing one is left to the upgrade
  every context gets at startup."
  [ds]
  (when-not (context/find-context ds admin-context)
    (context/ensure-context! ds admin-context)))

(defn ensure-trail!
  "skilj's `ensure_access_trail`, after every context's patches: the admin
  context's events may be `skilj_recorded`, its event types are registered,
  and every grant with no history yet gets a baseline."
  [ds]
  (widen-origin-kind! ds)
  (register-admin-event-types! ds)
  (let [n (baseline! ds)]
    (when (pos? n) (log/infof "skilj: access trail: recorded the starting state of %d grants that had no history" n))))

(defn ensure-admin!
  "The admin bounded context and its access trail, as skilj's startup
  ensures them: the context, its event types, and a baseline for every
  grant with no history yet."
  [ds]
  (ensure-admin-context! ds)
  (ensure-trail! ds))

;; --- roles -----------------------------------------------------------------------

(defn- row->role [row]
  (when row
    {:id (:id row) :external-subject (:external_subject row) :name (:name row) :superadmin (:superadmin row)
     :status (keyword (:status row)) :created-at (db/->instant (:created_at row))
     :revoked-at (some-> (:revoked_at row) db/->instant) :identity-subject-key (:identity_subject_key row)}))

(defn role [connectable id] (row->role (db/query-one connectable ["SELECT * FROM roles WHERE id = ?" id])))

(defn active-role-of-subject
  "The active Role whose external subject is `subject` (what a verified
  JWT's subject claim resolves to), or nil."
  [connectable subject]
  (row->role (db/query-one connectable ["SELECT * FROM roles WHERE external_subject = ? AND status = 'active'" subject])))

(defn roles [connectable] (mapv row->role (db/query connectable ["SELECT * FROM roles ORDER BY created_at, id"])))

(defn active-superadmin? [connectable]
  (:e (db/query-one connectable ["SELECT EXISTS (SELECT 1 FROM roles WHERE superadmin AND status = 'active') AS e"])))

(defn bootstrap-secret
  "A fresh bootstrap secret when no active superadmin exists, printed as
  skilj prints it; nil otherwise."
  [connectable]
  (when-not (active-superadmin? connectable)
    (let [secret ((requiring-resolve 'skilj.tokens/generate-secret))]
      (println (str "skilj: no active superadmin Role exists yet - bootstrap secret (use once, via the "
                    "createSuperadmin GraphQL mutation): " secret))
      secret)))

(defn require-superadmin! [caller]
  (cond
    (not= :active (:status caller)) (fail :role-not-active "this Role is not active")
    (not (:superadmin caller)) (fail :not-superadmin "only an active superadmin Role may perform this action")))

(defn- subject-claimed? [connectable external-subject]
  (:e (db/query-one connectable ["SELECT EXISTS (SELECT 1 FROM roles WHERE external_subject = ? AND status = 'active') AS e"
                                 external-subject])))

(defn- insert-role! [connectable {:keys [id external-subject name superadmin identity-subject-key]}]
  (row->role (db/query-one connectable ["INSERT INTO roles (id, external_subject, name, superadmin, status, created_at,
                                         revoked_at, identity_subject_key) VALUES (?, ?, ?, ?, 'active', now(), NULL, ?)
                                         RETURNING *" id external-subject name superadmin identity-subject-key])))

(defn create-superadmin!
  "skilj's CreateSuperadmin: the first superadmin, claimed with the
  `bootstrap` secret (an atom holding the secret this process printed, nil
  once used). Returns the Role."
  [ds bootstrap presented-secret name external-subject & [identity-subject-key]]
  (locking bootstrap
    (let [secret (or @bootstrap
                     (fail :bootstrap-secret-unavailable
                           (str "this process holds no bootstrap secret: it was already used, or an active superadmin "
                                "existed when the process started. If every superadmin has since been revoked, restart "
                                "to generate a new one.")))]
      (when (active-superadmin? ds)
        (reset! bootstrap nil)
        (fail :superadmin-already-exists "a superadmin Role already exists; the bootstrap secret can never be used again"))
      (when-not (MessageDigest/isEqual (.getBytes (str presented-secret) "UTF-8") (.getBytes ^String secret "UTF-8"))
        (fail :bootstrap-secret-mismatch "the presented bootstrap secret doesn't match"))
      (when (subject-claimed? ds external-subject)
        (fail :external-subject-already-claimed "this external_subject is already claimed by another active Role"))
      (let [created (jdbc/with-transaction [tx ds]
                      (db/query-one tx ["SELECT pg_advisory_xact_lock(hashtext('skilj_create_superadmin')::bigint) AS l"])
                      (when-not (active-superadmin? tx)
                        (insert-role! tx {:id (ids/token-id) :external-subject external-subject :name name
                                          :superadmin true :identity-subject-key identity-subject-key})))]
        (reset! bootstrap nil)
        (or created
            (fail :superadmin-already-exists "a superadmin Role already exists; the bootstrap secret can never be used again"))))))

(defn create-role!
  "skilj's CreateRole, by the superadmin `caller`."
  [ds caller {:keys [name superadmin external-subject identity-subject-key]}]
  (require-superadmin! caller)
  (when (subject-claimed? ds external-subject)
    (fail :external-subject-already-claimed "this external_subject is already claimed by another active Role"))
  (insert-role! ds {:id (ids/token-id) :external-subject external-subject :name name :superadmin (boolean superadmin)
                    :identity-subject-key identity-subject-key}))

(defn set-identity-subject-key!
  "Sets which kind of data subject the Role's identity is, by the superadmin
  `caller`."
  [ds caller role-id identity-subject-key]
  (require-superadmin! caller)
  (let [r (or (role ds role-id) (fail :not-found (str "no Role " role-id)))]
    (when-not (= :active (:status r)) (fail :role-not-active "this Role is not active"))
    (row->role (db/query-one ds ["UPDATE roles SET identity_subject_key = ? WHERE id = ? RETURNING *"
                                 identity-subject-key role-id]))))

(defn revoke-role!
  "skilj's RevokeRole: the Role and every active grant of it revoked, each
  recorded in the trail."
  [ds caller role-id]
  (require-superadmin! caller)
  (let [r (or (role ds role-id) (fail :not-found (str "no Role " role-id)))]
    (when-not (= :active (:status r)) (fail :role-not-active "this Role is not active"))
    (jdbc/with-transaction [tx ds]
      (when-not (db/query-one tx ["UPDATE roles SET status = 'revoked', revoked_at = now() WHERE id = ? AND status = 'active'
                                   RETURNING id" role-id])
        (fail :role-not-active "this Role is not active"))
      (doseq [{:keys [bounded_context]} (db/query tx ["SELECT bounded_context FROM role_access_mappings WHERE role_id = ?
                                                       AND status = 'active' ORDER BY bounded_context FOR UPDATE" role-id])]
        (db/execute! tx ["UPDATE role_access_mappings SET status = 'revoked', revoked_at = now() WHERE role_id = ?
                          AND bounded_context = ? AND status = 'active'" role-id bounded_context])
        (record! tx "AccessRevoked" role-id bounded_context (:id caller) {"reason" "role_revoked"})))
    (role ds role-id)))

;; --- grants ----------------------------------------------------------------------

(defn- array->set [a] (if a (set (.getArray ^java.sql.Array a)) #{}))

(defn- row->grant [row]
  (when row
    {:role-id (:role_id row) :bounded-context (:bounded_context row) :level (keyword (:level row))
     :can-read-sensitive (:can_read_sensitive row) :scope (:scope row)
     :capabilities (array->set (:capabilities row)) :delegable (array->set (:delegable row))
     :status (keyword (:status row)) :created-at (db/->instant (:created_at row))
     :revoked-at (some-> (:revoked_at row) db/->instant)}))

(defn grant
  "The active grant of the Role in the bounded context (the Role active
  too), or nil."
  [connectable role-id bounded-context]
  (row->grant (db/query-one connectable ["SELECT m.* FROM role_access_mappings m JOIN roles r ON r.id = m.role_id
                                          WHERE m.role_id = ? AND m.bounded_context = ? AND m.status = 'active'
                                          AND r.status = 'active'" role-id bounded-context])))

(defn grants-of-role
  "The Role's active grants."
  [connectable role-id]
  (mapv row->grant (db/query connectable ["SELECT m.* FROM role_access_mappings m JOIN roles r ON r.id = m.role_id
                                           WHERE m.role_id = ? AND m.status = 'active' AND r.status = 'active'
                                           ORDER BY m.bounded_context" role-id])))

(defn grants-in-context
  "Every grant in the bounded context, active or not."
  [connectable bounded-context]
  (mapv row->grant (db/query connectable ["SELECT * FROM role_access_mappings WHERE bounded_context = ?
                                           ORDER BY created_at, role_id" bounded-context])))

(defn grant!
  "skilj's GrantRoleAccessMapping, by the superadmin `caller`."
  [ds caller role-id bounded-context {:keys [level can-read-sensitive scope]}]
  (require-superadmin! caller)
  (let [r (or (role ds role-id) (fail :not-found (str "no Role " role-id)))
        ctx (db/query-one ds ["SELECT status FROM bounded_contexts WHERE name = ?" bounded-context])]
    (when-not (= :active (:status r)) (fail :role-not-active "this Role is not active"))
    (when-not ctx (fail :not-found (str "no bounded context " bounded-context)))
    (when-not (= "active" (:status ctx))
      (fail :bounded-context-archived "this bounded context is archived and accepts no new writes"))
    (when (db/query-one ds ["SELECT 1 FROM role_access_mappings WHERE role_id = ? AND bounded_context = ? AND status = 'active'"
                            role-id bounded-context])
      (fail :duplicate-active-mapping "this Role already holds an active RoleAccessMapping for this bounded context"))
    (let [g {:level level :can-read-sensitive (boolean can-read-sensitive) :scope scope :capabilities #{} :delegable #{}}]
      (jdbc/with-transaction [tx ds]
        (when-not (= "active" (:status (db/query-one tx ["SELECT status FROM roles WHERE id = ? FOR UPDATE" role-id])))
          (fail :role-not-active "this Role is not active"))
        (db/execute! tx ["INSERT INTO role_access_mappings (role_id, bounded_context, level, can_read_sensitive, scope,
                          capabilities, delegable, status, created_at) VALUES (?, ?, ?, ?, ?, '{}', '{}', 'active', now())"
                         role-id bounded-context (name level) (boolean can-read-sensitive) scope])
        (record! tx "AccessGranted" role-id bounded-context (:id caller) (grant-details g))))
    (grant ds role-id bounded-context)))

(defn revoke-grant!
  "skilj's RevokeRoleAccessMapping, by the superadmin `caller`. Returns the
  revoked grant."
  [ds caller role-id bounded-context]
  (require-superadmin! caller)
  (or (grant ds role-id bounded-context) (fail :grant-not-active "this RoleAccessMapping is not active"))
  (jdbc/with-transaction [tx ds]
    (when-not (db/query-one tx ["UPDATE role_access_mappings SET status = 'revoked', revoked_at = now()
                                 WHERE role_id = ? AND bounded_context = ? AND status = 'active' RETURNING role_id"
                                role-id bounded-context])
      (fail :grant-not-active "this RoleAccessMapping is not active"))
    (record! tx "AccessRevoked" role-id bounded-context (:id caller) {"reason" "grant_revoked"}))
  (row->grant (db/query-one ds ["SELECT * FROM role_access_mappings WHERE role_id = ? AND bounded_context = ?
                                 ORDER BY revoked_at DESC NULLS LAST LIMIT 1" role-id bounded-context])))

(defn valid-capability-name? [c]
  (and (string? c) (<= 1 (count c) 64) (re-matches #"[a-z0-9_-]+" c)))

(defn- check-capability-actor!
  "skilj's `check_capability_actor`: `actor` is `{:superadmin role}` or
  `{:admin grant}`."
  [actor target capability]
  (when-not (= :active (:status target)) (fail :grant-not-active "this RoleAccessMapping is not active"))
  (if-let [caller (:superadmin actor)]
    (require-superadmin! caller)
    (let [admin (:admin actor)]
      (cond
        (not= :active (:status admin)) (fail :grant-not-active "this RoleAccessMapping is not active")
        (not= :admin (:level admin)) (fail :insufficient-access-level "this grant's access level is too low for this action")
        (not= (:bounded-context admin) (:bounded-context target))
        (fail :grant-bounded-context-mismatch "this grant is for a different bounded context")
        (= (:role-id admin) (:role-id target)) (fail :self-grant-refused "an admin grant cannot change its own capabilities")
        (not (contains? (:delegable admin) capability))
        (fail :capability-not-delegable "this capability is not one this admin grant may delegate here")))))

(defn- actor-id [actor] (or (get-in actor [:superadmin :id]) (get-in actor [:admin :role-id])))

(defn grant-capability!
  "skilj's GrantCapabilityAsSuperadmin / GrantCapabilityAsAdmin."
  [ds actor role-id bounded-context capability]
  (let [target (or (grant ds role-id bounded-context) (fail :grant-not-active "this RoleAccessMapping is not active"))]
    (check-capability-actor! actor target capability)
    (when-not (valid-capability-name? capability)
      (fail :invalid-capability-name "this is not a valid capability name"))
    (when (or (contains? (:capabilities target) capability) (>= (count (:capabilities target)) max-capabilities))
      (fail :capability-not-added "this capability is already held, or the grant holds the most it may"))
    (jdbc/with-transaction [tx ds]
      (when-not (db/query-one tx ["UPDATE role_access_mappings SET capabilities = array_append(capabilities, ?)
                                   WHERE role_id = ? AND bounded_context = ? AND status = 'active'
                                   AND NOT (? = ANY(capabilities)) AND cardinality(capabilities) < ? RETURNING role_id"
                                  capability role-id bounded-context capability max-capabilities])
        (fail :capability-not-added "this capability is already held, or the grant holds the most it may"))
      (record! tx "CapabilityGranted" role-id bounded-context (actor-id actor)
               {"capability" capability "via" (if (:admin actor) "admin" "superadmin")}))
    (grant ds role-id bounded-context)))

(defn revoke-capability!
  "skilj's RevokeCapabilityAsSuperadmin / RevokeCapabilityAsAdmin."
  [ds actor role-id bounded-context capability]
  (let [target (or (grant ds role-id bounded-context) (fail :grant-not-active "this RoleAccessMapping is not active"))]
    (check-capability-actor! actor target capability)
    (when-not (contains? (:capabilities target) capability)
      (fail :capability-not-revoked "this capability is not held"))
    (jdbc/with-transaction [tx ds]
      (when-not (db/query-one tx ["UPDATE role_access_mappings SET capabilities = array_remove(capabilities, ?)
                                   WHERE role_id = ? AND bounded_context = ? AND status = 'active' AND ? = ANY(capabilities)
                                   RETURNING role_id" capability role-id bounded-context capability])
        (fail :capability-not-revoked "this capability is not held"))
      (record! tx "CapabilityRevoked" role-id bounded-context (actor-id actor)
               {"capability" capability "via" (if (:admin actor) "admin" "superadmin")}))
    (grant ds role-id bounded-context)))

(defn set-delegable!
  "skilj's SetDelegableCapabilities, by the superadmin `caller`."
  [ds caller role-id bounded-context delegable]
  (require-superadmin! caller)
  (let [target (or (grant ds role-id bounded-context) (fail :grant-not-active "this RoleAccessMapping is not active"))
        delegable (into (sorted-set) delegable)]
    (when-not (= :admin (:level target))
      (fail :insufficient-access-level "this grant's access level is too low for this action"))
    (when (or (> (count delegable) max-capabilities) (not-every? valid-capability-name? delegable))
      (fail :invalid-capability-name "this is not a valid capability name"))
    (jdbc/with-transaction [tx ds]
      (when-not (db/query-one tx ["UPDATE role_access_mappings SET delegable = ? WHERE role_id = ? AND bounded_context = ?
                                   AND status = 'active' RETURNING role_id"
                                  (.createArrayOf ^java.sql.Connection tx "text" (into-array String delegable)) role-id bounded-context])
        (fail :grant-not-active "this RoleAccessMapping is not active"))
      (record! tx "DelegableCapabilitiesSet" role-id bounded-context (:id caller) {"delegable" (vec delegable)}))
    (grant ds role-id bounded-context)))

;; --- identity provider -----------------------------------------------------------

(def ^:private algorithms
  {:rs256 {:java "SHA256withRSA" :jws "RS256" :kty :rsa}
   :rs384 {:java "SHA384withRSA" :jws "RS384" :kty :rsa}
   :rs512 {:java "SHA512withRSA" :jws "RS512" :kty :rsa}
   :es256 {:java "SHA256withECDSAinP1363Format" :jws "ES256" :kty :ec :curve "P-256" :sig-len 64}
   :es384 {:java "SHA384withECDSAinP1363Format" :jws "ES384" :kty :ec :curve "P-384" :sig-len 96}})

(def ^:private ec-curve-names {"P-256" "secp256r1" "P-384" "secp384r1"})

(def ^:private ec-param-specs
  (delay
    (into {}
          (map (fn [[crv std-name]]
                 (let [params (doto (AlgorithmParameters/getInstance "EC")
                                (.init (ECGenParameterSpec. std-name)))]
                   [crv (.getParameterSpec params ECParameterSpec)])))
          ec-curve-names)))

(defn- ec-curve-matches? [^ECParameterSpec actual ^ECParameterSpec expected]
  (and actual expected
       (= (.getCurve actual) (.getCurve expected))
       (= (.getGenerator actual) (.getGenerator expected))
       (= (.getOrder actual) (.getOrder expected))
       (= (.getCofactor actual) (.getCofactor expected))))

(defn- key-matches-alg? [key {:keys [kty curve]}]
  (case kty
    :rsa (instance? RSAPublicKey key)
    :ec (and (instance? ECPublicKey key)
             (ec-curve-matches? (.getParams ^ECPublicKey key) (get @ec-param-specs curve)))
    false))

(def ^:private max-jwks-bytes (* 2 1024 1024))
(def ^:private jwks-fetch-timeout (Duration/ofSeconds 10))
(def ^:private max-valid-until-epoch 4294967295.0)
(def ^:private ^ObjectMapper strict-jwks-mapper
  (.enable (jsonista/object-mapper {}) DeserializationFeature/FAIL_ON_TRAILING_TOKENS))

(defn identity-provider
  "A trusted identity provider - skilj's `IdpConfig`: `{:jwks-url ..
  :issuer .. :audiences [..] :algorithm :rs256}`, optionally
  `:subject-claim` (default \"sub\") and `:identity-subject-key`. Its
  signing keys are fetched from the JWKS and cached for five minutes."
  [{:keys [jwks-url issuer audiences audience algorithm subject-claim] :as config}]
  (when-not (and jwks-url issuer (or (seq audiences) audience) (algorithms (or algorithm :rs256)))
    (fail :invalid-config "an identity provider needs :jwks-url, :issuer, :audiences and a supported :algorithm"))
  (assoc config
         :audiences (vec (or audiences [audience]))
         :algorithm (or algorithm :rs256)
         :subject-claim (or subject-claim "sub")
         :cache (atom {:keys {} :fetched-at nil :last-refetch nil})))

(def ^:private http (delay (HttpClient/newHttpClient)))

(defn- b64url ^bytes [^String s] (.decode (Base64/getUrlDecoder) s))

(defn- jwk->key [{:strs [kty n e crv x y]}]
  (case kty
    "RSA" (.generatePublic (KeyFactory/getInstance "RSA")
                           (RSAPublicKeySpec. (BigInteger. 1 (b64url n)) (BigInteger. 1 (b64url e))))
    "EC" (when-let [^ECParameterSpec spec (get @ec-param-specs crv)]
           (.generatePublic (KeyFactory/getInstance "EC")
                            (ECPublicKeySpec. (ECPoint. (BigInteger. 1 (b64url x)) (BigInteger. 1 (b64url y))) spec)))
    nil))

(defn- oversized-content-length? [^HttpResponse$ResponseInfo info ^long max-bytes]
  (some (fn [^String v]
          (try
            (> (Long/parseLong (str/trim v)) max-bytes)
            (catch NumberFormatException _ false)))
        (.allValues (.headers info) "content-length")))

(defn- failed-jwks-subscriber [^Throwable err]
  (let [cf (doto (CompletableFuture.) (.completeExceptionally err))]
    (reify HttpResponse$BodySubscriber
      (getBody [_] cf)
      (onSubscribe [_ sub] (.cancel ^Flow$Subscription sub))
      (onNext [_ _])
      (onError [_ _])
      (onComplete [_]))))

(defn- bounded-jwks-subscriber [^long max-bytes abort-ref]
  (let [cf (CompletableFuture.)
        out (ByteArrayOutputStream.)
        done? (atom false)
        sub-ref (atom nil)
        total-ref (atom 0)
        scratch (byte-array 8192)
        abort! (fn [^Throwable err]
                 (when (compare-and-set! done? false true)
                   (when-let [^Flow$Subscription sub @sub-ref] (.cancel sub))
                   (.completeExceptionally cf err)))]
    (reset! abort-ref abort!)
    (reify HttpResponse$BodySubscriber
      (getBody [_] cf)
      (onSubscribe [_ sub]
        (if @done?
          (.cancel ^Flow$Subscription sub)
          (do
            (reset! sub-ref sub)
            (if @done?
              (.cancel ^Flow$Subscription sub)
              (.request ^Flow$Subscription sub Long/MAX_VALUE)))))
      (onNext [_ items]
        (when-not @done?
          (loop [bufs (seq ^List items)]
            (when (and bufs (not @done?))
              (let [^ByteBuffer buf (first bufs)
                    rem (long (.remaining buf))]
                (cond
                  (zero? rem)
                  (recur (next bufs))

                  (> rem (- max-bytes (long @total-ref)))
                  (abort! (ex-info (str "JWKS response exceeds " max-bytes " bytes") {}))

                  :else
                  (do
                    (loop [left rem]
                      (when (pos? left)
                        (let [n (int (min left (long (alength scratch))))]
                          (.get buf scratch 0 n)
                          (.write out scratch 0 n)
                          (recur (- left n)))))
                    (swap! total-ref + rem)
                    (recur (next bufs)))))))))
      (onError [_ t]
        (when (compare-and-set! done? false true)
          (.completeExceptionally cf t)))
      (onComplete [_]
        (when (compare-and-set! done? false true)
          (try
            (.complete cf (String. (.toByteArray out) StandardCharsets/UTF_8))
            (catch Throwable t
              (.completeExceptionally cf t))))))))

(defn- bounded-jwks-handler [^long max-bytes abort-ref]
  (reify HttpResponse$BodyHandler
    (apply [_ info]
      (let [status (.statusCode info)]
        (cond
          (not (<= 200 status 299))
          (failed-jwks-subscriber (ex-info (str "HTTP status " status) {}))

          (oversized-content-length? info max-bytes)
          (failed-jwks-subscriber (ex-info (str "JWKS response exceeds " max-bytes " bytes") {}))

          :else
          (bounded-jwks-subscriber max-bytes abort-ref))))))

(defn- refetch! [{:keys [jwks-url cache]}]
  (let [keys (try
               (let [^Duration timeout jwks-fetch-timeout
                     req (-> (HttpRequest/newBuilder (URI/create jwks-url))
                             (.timeout timeout)
                             .GET
                             .build)
                     abort-ref (atom nil)
                     fut (.sendAsync ^HttpClient @http req (bounded-jwks-handler max-jwks-bytes abort-ref))
                     ^HttpResponse r (try
                                       (.get fut (.toNanos timeout) TimeUnit/NANOSECONDS)
                                       (catch TimeoutException _
                                         (when-let [abort! @abort-ref]
                                           (abort! (HttpTimeoutException. "request timed out")))
                                         (.cancel fut true)
                                         (throw (HttpTimeoutException. "request timed out")))
                                       (catch ExecutionException e
                                         (throw (or (.getCause e) e)))
                                       (catch InterruptedException e
                                         (when-let [abort! @abort-ref] (abort! e))
                                         (.cancel fut true)
                                         (.interrupt (Thread/currentThread))
                                         (throw e)))
                     body ^String (.body r)
                     parsed (jsonista/read-value body strict-jwks-mapper)
                     _ (when-not (map? parsed)
                         (throw (ex-info "JWKS response is not a JSON object" {})))
                     jwks-keys (get parsed "keys")
                     _ (when-not (sequential? jwks-keys)
                         (throw (ex-info "JWKS keys field is not an array" {})))]
                 (into {}
                       (keep (fn [jwk]
                               (when (map? jwk)
                                 (let [kid (get jwk "kid")]
                                   (when (string? kid)
                                     (when-let [k (try (jwk->key jwk) (catch Exception _ nil))]
                                       [kid k]))))))
                       jwks-keys))
               (catch Exception e
                 (let [msg (or (.getMessage e) (some-> (.getCause e) .getMessage) (.getSimpleName (class e)))]
                   (fail :jwks-fetch-failed (str "fetching the trusted IdP's JWKS failed: " msg) {"0" msg}))))]
    (swap! cache assoc :keys keys :fetched-at (System/currentTimeMillis))))

(defn- key-for [{:keys [cache] :as idp} kid]
  (let [fresh? #(some-> (:fetched-at @cache) (- (System/currentTimeMillis)) - (< 300000))]
    (or (when (fresh?) (get-in @cache [:keys kid]))
        (locking cache
          (or (when (fresh?) (get-in @cache [:keys kid]))
              (let [now (System/currentTimeMillis)]
                (when-not (some-> (:last-refetch @cache) (- now) - (< 5000))
                  (swap! cache assoc :last-refetch now)
                  (refetch! idp)
                  (when (fresh?) (get-in @cache [:keys kid])))))))))

(defn- claim-epoch [v]
  (when (number? v)
    (let [d (double v)]
      (when (and (Double/isFinite d) (not (neg? d)))
        d))))

(defn verify-jwt
  "skilj's `verify_jwt`: the subject (and `:valid-until`, epoch seconds) of a
  JWT the identity provider signed, checked for its algorithm, issuer,
  audience, expiry and not-before (with skilj's 60 seconds of leeway).
  Throws `:malformed-jwt`, `:jwt-missing-key-id`, `:unknown-signing-key`,
  `:jwt-verification-failed` or `:missing-subject-claim`."
  [{:keys [issuer audiences algorithm subject-claim] :as idp} ^String jwt]
  (let [parts (str/split jwt #"\." -1)
        malformed #(fail :malformed-jwt (str "the presented JWT is malformed: " %) {"0" %})
        _ (when-not (= 3 (count parts)) (malformed "InvalidToken"))
        header (try (json/read-str (String. (b64url (first parts)) StandardCharsets/UTF_8)) (catch Exception _ (malformed "InvalidToken")))
        _ (when-not (map? header) (malformed "InvalidToken"))
        kid (or (get header "kid") (fail :jwt-missing-key-id "the presented JWT has no key id (kid) header, so no JWKS entry can verify it"))
        key (or (key-for idp kid)
                (fail :unknown-signing-key "the presented JWT's key id (kid) doesn't match any key in the trusted IdP's JWKS, even after a refetch"))
        {:keys [java jws sig-len] :as alg-spec} (algorithms algorithm)
        failed #(fail :jwt-verification-failed (str "the presented JWT failed verification: " %) {"0" %})
        _ (when-not (= jws (get header "alg")) (failed "InvalidAlgorithm"))
        _ (when-not (key-matches-alg? key alg-spec) (failed "InvalidSignature"))
        sig (try (b64url (nth parts 2)) (catch Exception _ (failed "InvalidSignature")))
        _ (when (and sig-len (not= (long sig-len) (long (alength sig)))) (failed "InvalidSignature"))
        ok (try (doto (Signature/getInstance java)
                  (.initVerify ^PublicKey key)
                  (.update (.getBytes (str (first parts) "." (second parts)) StandardCharsets/UTF_8)))
                (catch Exception _ nil))
        _ (when-not (and ok (try (.verify ^Signature ok sig) (catch Exception _ false))) (failed "InvalidSignature"))
        claims (try (json/read-str (String. (b64url (second parts)) StandardCharsets/UTF_8)) (catch Exception _ (failed "InvalidToken")))
        _ (when-not (map? claims) (failed "InvalidToken"))
        now (quot (System/currentTimeMillis) 1000)
        leeway 60]
    (doseq [c ["exp" "iss" "aud"]]
      (when-not (contains? claims c) (failed (str "Missing required claim: " c))))
    (let [exp (or (claim-epoch (get claims "exp")) (failed "exp is not a valid timestamp"))]
      (when (< (+ exp leeway) now) (failed "ExpiredSignature"))
      (when (contains? claims "nbf")
        (let [nbf (or (claim-epoch (get claims "nbf")) (failed "nbf is not a valid timestamp"))]
          (when (> nbf (+ now leeway)) (failed "ImmatureSignature"))))
      (when-not (= issuer (get claims "iss")) (failed "InvalidIssuer"))
      (let [aud (get claims "aud")
            auds (if (sequential? aud) aud [aud])]
        (when-not (some (set audiences) auds) (failed "InvalidAudience")))
      (let [subject (get claims subject-claim)]
        (when-not (string? subject)
          (fail :missing-subject-claim (str "the presented JWT's verified claims have no " subject-claim
                                            " claim to trust as the subject") {"0" subject-claim}))
        {:subject subject :valid-until (+ (long (min max-valid-until-epoch exp)) leeway)}))))

(defn role-for-jwt
  "The active Role whose external subject the verified JWT names; throws
  `:unrecognised-subject` when there is none."
  [ds idp jwt]
  (let [{:keys [subject valid-until]} (verify-jwt idp jwt)]
    (or (some-> (active-role-of-subject ds subject) (assoc :valid-until valid-until))
        (fail :unrecognised-subject "no active Role's external_subject matches this JWT's subject claim"))))
