(ns skilj.doctor
  "Whether an application's declarations will work, checked before it starts
  (skilj's `SkiljBuilder::doctor`, docs/architecture.md §259).

  `doctor` reports every problem it finds as a finding with a stable code,
  where `start!` stops at the first: what `start!` refuses about the config
  and the declarations, without a database; and, with one, every declared
  type against the one stored, the stored blind tags and data keys, and
  what startup would change or refuse in the database. It never writes:
  every connection it opens is read only, and it starts nothing.

  `run` is the front end of an application's `doctor` entry point: it reads
  `DATABASE_URL`, or the config's `:database-url`, and prints the report as
  text or, with `--format json`, as JSON. It exits 1 when a finding is an
  error, 0 otherwise, and 2 for a usage error.

  What doctor can't predict, because only writing shows it: folding the
  history into a new synchronous projection, migrations, the database
  role's permissions, and a key provider's writes.

  Where it differs from skilj's: skilj-clj registers as the system, with no
  reconciliation role, so no grant is checked and nothing is reported as
  skipped for want of one; and the report's `preflight` is skilj-clj's own,
  what its startup checks in the database (see `preflight`)."
  (:require [clojure.string :as str]
            [skilj.access :as access]
            [skilj.approvals :as approvals]
            [skilj.blind :as blind]
            [skilj.context :as context]
            [skilj.db :as db]
            [skilj.declarations :as decl]
            [skilj.encryption :as enc]
            [skilj.errors :as errors]
            [skilj.fields :as fields]
            [skilj.json :as json]
            [skilj.local :as local]
            [skilj.master-keys :as master-keys]
            [skilj.mcp :as mcp]
            [skilj.migrate :as migrate]
            [skilj.refusals :as refusals]
            [skilj.registry :as registry]
            [skilj.schema :as schema]
            [skilj.snapshots :as snapshots]
            [skilj.stances :as stances])
  (:import (java.io OutputStreamWriter Writer)
           (java.nio.charset StandardCharsets)
           (java.sql SQLException)
           (java.util.concurrent LinkedBlockingQueue TimeUnit)))

(def report-version
  "The version of the report's own layout, skilj's `REPORT_VERSION`."
  1)

;; --- findings -------------------------------------------------------------------------

(defn- finding
  "One finding: `severity` :error, :warning or :info, skilj's `code`, and
  where it is, with the hint and guide skilj gives the code."
  [severity code message & {:keys [bounded-context kind name fields]}]
  (let [{:keys [hint guide]} (get @errors/guidance code)]
    {:severity severity :code code :bounded-context bounded-context :kind kind :name name
     :fields (vec fields) :message message :hint hint :guide guide}))

(defn- error [code message & place] (apply finding :error code message place))
(defn- warning [code message & place] (apply finding :warning code message place))
(defn- info [code message & place] (apply finding :info code message place))

(defn- same-finding?
  "What makes two findings the same one."
  [a b]
  (= (select-keys a [:code :bounded-context :kind :name :fields :message])
     (select-keys b [:code :bounded-context :kind :name :fields :message])))

(defn- push
  "`findings` with `f` added, unless it is there already."
  [findings f]
  (if (some #(same-finding? f %) findings) findings (conj findings f)))

(defn- has-code? [findings code] (some #(= code (:code %)) findings))

(defn- of-exception
  "The finding an ex-info skilj-clj threw stands for."
  [severity e & place]
  (apply finding severity (errors/code-string (:skilj/error (ex-data e))) (ex-message e) place))

(defn- database-error [what e]
  (error "database_error" (str what ": " (or (ex-message e) (str e)))))

(defn- kind-name [kind]
  (case kind :event-type "event_type" :command-type "command_type" :projection "projection"
        :snapshot "snapshot" :blind-tag "blind_tag" kind))

(defn- problem-finding
  "A finding for one declaration problem of `kind` `name` in `bc`."
  [p bc kind name]
  (error (decl/problem-code p) (decl/problem-message p bc kind name)
         :bounded-context bc :kind (kind-name kind) :name name :fields (:fields p)))

;; --- what is declared -----------------------------------------------------------------

(defn- declared
  "Every declaration of `kind` (:event-types, :command-types or
  :projections) in `contexts`, as `[bc definition]` sorted by context and
  name. Event types include the built-in ones `:retractions` and `:doubts`
  declare."
  [contexts kind]
  (sort-by (fn [[bc d]] [bc (str (:name d))])
           (for [[bc definition] contexts
                 d (cond-> (vec (get definition kind))
                     (= kind :event-types) (into (stances/declarations definition)))]
             [bc d])))

(defn- projection-problems
  "skilj's `projection_declaration_problems`: an invalid state schema (which
  suppresses the compatibility check), an invalid capability name, each
  event type consumed twice, and each incompatibility with the stored state
  schema."
  [{:keys [schema requires-capability consumes]} stored-schema]
  (let [schema-text (schema/schema-text schema)
        schema-ok (schema/valid-schema? schema-text)
        problem (fn [code fields & [detail]]
                  {:code code :message (errors/message code {"0" (first fields)}) :fields (vec fields)
                   :detail detail :blob? false})]
    (vec
     (concat
      (when-not schema-ok [(problem "invalid_schema" [])])
      (when (and (some? requires-capability)
                 (not (and (string? requires-capability) (fields/valid-capability-name? requires-capability))))
        [(problem "invalid_capability_name" [(str requires-capability)])])
      (when (sequential? consumes)
        ;; Each name once, where it is named a second time.
        (->> (reduce (fn [[seen reported] n]
                       [(conj seen n) (cond-> reported (and (seen n) (not (some #{n} reported))) (conj n))])
                     [#{} []] consumes)
             second
             (map #(problem "duplicate_consumed_event_type" [%]))))
      (when (and schema-ok stored-schema)
        (for [i (schema/incompatibilities stored-schema schema-text)]
          (problem "schema_incompatible" (if (:field i) [(:field i)] []) (decl/incompatibility-text i))))))))

(defn- approval-problem [bc {:keys [name] :as definition}]
  (when-let [{:keys [deadline-seconds]} (registry/approval-policy definition)]
    (when-not (approvals/deadline-in-range? deadline-seconds)
      (error "invalid_approval_policy" (errors/message "invalid_approval_policy")
             :bounded-context bc :kind "command_type" :name name))))

(defn- shape-finding [bc kind {:keys [name] :as definition}]
  (when-let [e (registry/shape-problem kind definition)]
    (of-exception :error e :bounded-context bc :kind (kind-name kind) :name (when (string? name) name))))

;; --- without a database ---------------------------------------------------------------

(defn- static-checks
  "Everything doctor checks without a database."
  [{:keys [contexts key-provider] :as config} check-database?]
  (as-> [] findings
    (reduce push findings
            (for [{:keys [code message bounded-context kind name fields]} (refusals/all config)]
              (error (errors/code-string code) message :bounded-context bounded-context :kind kind :name name
                     :fields fields)))
    (reduce push findings
            (for [[bc d] (declared contexts :event-types)
                  f (or (some-> (shape-finding bc :event-type d) vector)
                        (map #(problem-finding % bc :event-type (:name d)) (decl/problems :event-type d nil)))]
              f))
    (reduce push findings
            (for [[bc d] (declared contexts :command-types)
                  f (or (some-> (shape-finding bc :command-type d) vector)
                        (concat (map #(problem-finding % bc :command-type (:name d)) (decl/problems :command-type d nil))
                                (some-> (approval-problem bc d) vector)))]
              f))
    (reduce push findings
            (for [[bc {:keys [name consumes] :as d}] (declared contexts :projections)
                  f (or (some-> (shape-finding bc :projection d) vector)
                        (concat
                         (map #(problem-finding % bc :projection name) (projection-problems d nil))
                         (when-not check-database?
                           (let [types (into #{} (map (comp :name second)) (declared {bc (get contexts bc)} :event-types))]
                             (for [c (sort consumes) :when (not (types c))]
                               (info "not_checked"
                                     (str "projection " name " consumes event type " c ", which this application"
                                          " doesn't declare in bounded context " bc "; startup skips the projection"
                                          " unless another application registered it, which only a database shows")
                                     :bounded-context bc :kind "projection" :name name :fields [c]))))))]
              f))
    (if key-provider
      findings
      (reduce push findings
              (for [[[bc name kind] d] (sort-by first (concat (for [[bc d] (declared contexts :event-types)]
                                                               [[bc (:name d) "event_type"] d])
                                                             (for [[bc d] (declared contexts :command-types)]
                                                               [[bc (:name d) "command_type"] d])))
                    :let [fs (concat (map :field (:sensitive-fields d))
                                     (map :field (filter :subject-key (:blob-fields d))))]
                    :when (seq fs)]
                (warning "encryption_master_key_not_configured"
                         (str (decl/label kind) " " name " in bounded context " bc " declares sensitive fields or"
                              " blob fields with a subject, and no key_provider is configured: startup succeeds,"
                              " but its first write needing the key is refused")
                         :bounded-context bc :kind kind :name name :fields fs))))))

;; --- against a database ---------------------------------------------------------------

(defn- unreadable-before-upgrade?
  "An undefined column, table or schema: a schema older than a read
  selects."
  [e]
  (let [e (if (instance? SQLException e) e (.getCause ^Throwable e))]
    (and (instance? SQLException e) (contains? #{"42703" "42P01" "3F000"} (.getSQLState ^SQLException e)))))

(defn- read-context
  "How bounded context `bc` reads: `[:stored row]`, `[:new]` or
  `[:unreadable]`, with any finding the read gives."
  [ds bc]
  (try
    (if-let [row (context/find-context ds bc)]
      (try (context/check-shape! ds bc)
           [[:stored row]]
           (catch clojure.lang.ExceptionInfo e
             [[:unreadable] (error "outdated_bounded_context" (ex-message e) :bounded-context bc)]))
      [[:new]])
    (catch Exception e
      [[:unreadable]
       (if (unreadable-before-upgrade? e)
         (info "not_checked" (str "bounded context " bc " can't be read until startup upgrades the database: its"
                                  " registrations were not compared")
               :bounded-context bc)
         (database-error (str "could not read bounded context " bc) e))])))

(defn- type-row [ds bc kind name]
  (db/query-one ds [(str "SELECT name, schema, schema_version, owner_tag_key, registered_by_version,"
                         " tag_mappings::text AS tag_mappings, sensitive_fields::text AS sensitive_fields,"
                         " private_fields::text AS private_fields, blob_fields::text AS blob_fields"
                         (when (= :event-type kind)
                           ", system_triggered_allowed, system_triggered_schedule, missed_occurrence_policy")
                         " FROM " (db/schema-ident bc) (if (= :event-type kind) ".event_types" ".command_types")
                         " WHERE name = ?")
                    name]))

(defn- kept-newer [bc kind name]
  (info "registration_kept_newer"
        (str (decl/label kind) " " name " in bounded context " bc " was registered by a newer version of the"
             " application; startup keeps the stored registration")
        :bounded-context bc :kind (kind-name kind) :name name))

(defn- archived [bc kind name]
  (error "bounded_context_archived"
         (str (decl/label kind) " " name " in bounded context " bc ": " (errors/message "bounded_context_archived"))
         :bounded-context bc :kind (kind-name kind) :name name))

(defn- older-version? [app-version registered-by]
  (boolean (and app-version registered-by (< app-version registered-by))))

(defn- blind-keys
  "The blind tag keys of `bc`: stored, and the ones the application declares
  there, which startup registers before the types."
  [ds bc stored? declared-blind]
  (into (if stored? (blind/stored-keys ds bc) #{}) (map :tag-key declared-blind)))

(defn- type-findings
  "What startup decides for one declared event or command type, against the
  stored one (`decide_event_type`, `decide_command_type`)."
  [ds {:keys [application-version]} bc kind {:keys [name] :as d} [state row-or-nil] declared-blind findings]
  (let [stored? (= :stored state)
        row (when stored? (type-row ds bc kind name))]
    (if (and row (older-version? application-version (:registered_by_version row)))
      [(kept-newer bc kind name)]
      (let [[effective] (registry/effective-declaration d row)
            problems (decl/problems kind effective (decl/stored-shape row))
            archived? (and stored? (not= "active" (:status row-or-nil)))]
        (cond
          archived? (into [(archived bc kind name)] (map #(problem-finding % bc kind name) problems))
          (and (seq problems) row (registry/older-than-stored? kind (first problems) row effective))
          [(kept-newer bc kind name)]
          (seq problems) (mapv #(problem-finding % bc kind name) problems)
          :else
          (let [keys (blind-keys ds bc stored? declared-blind)
                mismatched (->> (:tag-mappings effective)
                                (keep #(when (not= (boolean (:blind %)) (contains? keys (:key %))) (:key %)))
                                distinct
                                (remove (fn [k] (some #(and (= "blind_tag_mismatch" (:code %)) (= bc (:bounded-context %))
                                                            (= (kind-name kind) (:kind %)) (= name (:name %))
                                                            (some #{k} (:fields %)))
                                                      findings))))]
            (when (seq mismatched)
              [(error "blind_tag_mismatch"
                      (str (decl/label kind) " " name " in bounded context " bc ": "
                           (errors/message "blind_tag_mismatch")
                           ": each key is blind exactly when the bounded context has a blind tag for it")
                      :bounded-context bc :kind (kind-name kind) :name name :fields (vec mismatched))])))))))

(defn- projection-findings
  "What startup does with one declared projection against the stored one."
  [ds {:keys [application-version contexts]} bc {:keys [name consumes schema] :as d} [state context-row]]
  (let [stored? (= :stored state)
        declared-types (into #{} (map (comp :name second)) (declared {bc (get contexts bc)} :event-types))
        unregistered (when stored? (set (registry/unregistered-event-types ds bc (vec consumes))))
        skipped (for [c (sort consumes)
                      :when (and (not (declared-types c)) (or (not stored?) (contains? unregistered c)))]
                  (error "skipped_no_access"
                         (str "projection " name " consumes event type " c ", which is neither declared by this"
                              " application nor stored in bounded context " bc ": startup skips the projection")
                         :bounded-context bc :kind "projection" :name name :fields [c]))
        row (when stored?
              (db/query-one ds [(str "SELECT schema, registered_by_version FROM " (db/schema-ident bc)
                                     ".projections WHERE name = ?") name]))
        archived? (and stored? (not= "active" (:status context-row)))
        problems (projection-problems d (:schema row))]
    (concat
     skipped
     (cond
       (and row (older-version? application-version (:registered_by_version row))) [(kept-newer bc :projection name)]
       (and (not archived?) (seq problems) (every? #(= "schema_incompatible" (:code %)) problems)
            (schema/backwards-compatible? (schema/schema-text schema) (:schema row)))
       [(kept-newer bc :projection name)]
       :else (concat (when archived? [(archived bc :projection name)])
                     (map #(problem-finding % bc :projection name) problems))))))

(defn- blind-index [ds {:keys [contexts blind-index-key previous-blind-index-keys]}]
  (blind/index (cond-> (vec previous-blind-index-keys) blind-index-key (conj blind-index-key))
               (into {} (for [[c {:keys [blind-tags]}] contexts, d blind-tags] [[c (:tag-key d)] d]))
               (fn [c] (when-not (contains? contexts c)
                         (:dispatch_template (db/query-one ds ["SELECT dispatch_template FROM bounded_contexts
                                                               WHERE name = ?" c]))))))

(defn- mapped-in-the-clear? [ds bc tag-key]
  (let [s (db/schema-ident bc)
        clear (fn [table] (str "EXISTS (SELECT 1 FROM " s "." table " t, jsonb_array_elements(t.tag_mappings) m"
                               " WHERE m->>'key' = ? AND NOT coalesce((m->>'blind')::boolean, false))"))]
    (:in_use (db/query-one ds [(str "SELECT " (clear "event_types") " OR " (clear "command_types") " AS in_use")
                               tag-key tag-key]))))

(defn- blind-tag-findings
  "Declared blind tags not stored yet, which startup registers: refused when
  a type maps the key in the clear."
  [ds contexts states]
  (for [[bc {:keys [blind-tags]}] (sort-by key contexts)
        :when (= :stored (first (get states bc)))
        :let [stored (blind/stored-keys ds bc)]
        {:keys [tag-key]} (sort-by :tag-key blind-tags)
        :when (and (not (contains? stored tag-key)) (mapped-in-the-clear? ds bc tag-key))]
    (error "blind_tag_key_in_use" (errors/message "blind_tag_key_in_use" {"0" tag-key})
           :bounded-context bc :kind "blind_tag" :name tag-key :fields [tag-key])))

(defn- stored-blind-tag-findings [ds config]
  (when (some (comp seq :blind-tags) (vals (:contexts config)))
    (try
      (mapv (fn [{:keys [context tag-key error]}]
              (of-exception :error error :bounded-context context :kind "blind_tag" :name tag-key :fields [tag-key]))
            (:problems (blind/stored-problems ds (blind-index ds config) false)))
      (catch Exception e
        (if (unreadable-before-upgrade? e)
          [(info "not_checked" "the stored blind tags can't be read until startup upgrades the database")]
          [(database-error "could not read the stored blind tags" e)])))))

(defn- data-key-findings [ds {:keys [key-provider legacy-encryption-master-key]}]
  (when key-provider
    (try
      (mapv (fn [[bc e]] (of-exception :error e :bounded-context bc))
            (master-keys/data-key-problems ds (enc/key-service key-provider legacy-encryption-master-key)))
      (catch Exception e
        (if (unreadable-before-upgrade? e)
          [(info "not_checked" "the stored data keys can't be read until startup upgrades the database")]
          [(database-error "could not check the stored data keys" e)])))))

(defn- stored-tag-keys
  "The tag keys the stored event types of each stored bounded context with a
  command type map; nil where they can't be read."
  [ds contexts states]
  (into {}
        (for [[bc _] (declared contexts :command-types)
              :let [[state] (get states bc)]
              :when (#{:stored :unreadable} state)]
          [bc (when (= :stored state)
                (into #{} (comp (mapcat #(json/read-str (:m %))) (map #(get % "key")))
                      (db/query ds [(str "SELECT tag_mappings::text AS m FROM " (db/schema-ident bc) ".event_types")])))])))

(defn- command-warnings
  "What a command reads: nothing at all, or a tag key no event type of its
  bounded context maps (`stored` adds the stored event types' keys; nil
  for a bounded context whose keys couldn't be read, where none is
  unmatched)."
  [contexts stored]
  (for [[bc {:keys [name tag-mappings consistency-query]}] (declared contexts :command-types)
        f (concat
           (when (and (empty? tag-mappings) (empty? consistency-query))
             [(warning "command_reads_nothing"
                       (str "command type " name " in bounded context " bc " has no tag mappings and no"
                            " consistency query, so decide() always sees no events; declare consistency_query()"
                            " with QueryItemMapping::nothing() (:consistency-query [(skilj/nothing)]) if that is"
                            " meant")
                       :bounded-context bc :kind "command_type" :name name)])
           (when-not (and (contains? stored bc) (nil? (get stored bc)))
             (let [declared-keys (into #{} (comp (mapcat (comp :tag-mappings second)) (map :key))
                                       (declared {bc (get contexts bc)} :event-types))
                   unmatched (->> tag-mappings (map :key) distinct
                                  (remove #(or (declared-keys %) (contains? (get stored bc) %))))]
               (when (seq unmatched)
                 [(warning "command_tag_unmatched"
                           (str "command type " name " in bounded context " bc " maps tag keys no event type of"
                                " its bounded context maps, so they match no event: " (str/join ", " unmatched))
                           :bounded-context bc :kind "command_type" :name name :fields (vec unmatched))]))))]
    f))

;; --- what startup would change --------------------------------------------------------

(defn- contexts-to-patch
  "The bounded contexts startup would bring up to the shape it writes: of
  those it ensures (the declared ones it can read, `states`, and the admin
  context when `config` has it ensured), the ones whose `blob_bytes.bytes`
  isn't on `STORAGE EXTERNAL` yet (§279). Sorted, as skilj lists them."
  [ds {:keys [identity-provider key-provider]} states]
  (let [admin access/admin-context
        admin? (and (or identity-provider key-provider) (not (contains? states admin))
                    (context/find-context ds admin)
                    (try (context/check-shape! ds admin) true
                         (catch clojure.lang.ExceptionInfo _ false)))]
    (->> (concat (for [[bc [state]] states :when (= :stored state)] bc) (when admin? [admin]))
         (filter #(context/blob-storage-outdated? ds %))
         sort vec)))

(defn preflight
  "What skilj-clj's startup would change or refuse in the database `ds`,
  found reading only - skilj-clj's counterpart of skilj's preflight
  (§249). skilj-clj applies the global migrations and records the schema
  level, but of skilj's bounded-context patches applies only the blob
  storage one (§279), to `to-patch`: a declared context that predates the
  shape it writes in any other way is refused (`outdated_bounded_context`),
  for a current skilj (Rust) instance to upgrade. `{:verdict :up-to-date|
  :upgrade-needed|:refused :refusals [{:code :detail}] :summary}`, the
  summary worded as skilj's."
  [ds outdated to-patch]
  (let [{:keys [refusals pending level-recorded? min-level-recorded?]} (migrate/inspect ds)
        refusals (into refusals (for [[_ detail] (sort-by key outdated)]
                                  {:code "outdated_bounded_context" :detail detail}))
        upgrade? (or (seq pending) (not level-recorded?) (not min-level-recorded?) (seq to-patch))
        parts (concat (for [{:keys [code]} refusals] (str "refused: " code))
                      (when (seq pending) [(str (count pending) " global migration(s) pending")])
                      (when-not level-recorded? [(str "schema level " migrate/schema-level " not recorded yet")])
                      (when-not min-level-recorded?
                        [(str "minimum compatible schema level " migrate/schema-level " not recorded yet")])
                      (when (seq to-patch)
                        [(str (count to-patch) " bounded context(s) to patch: " (str/join ", " to-patch))]))]
    {:verdict (cond (seq refusals) :refused upgrade? :upgrade-needed :else :up-to-date)
     :refusals refusals
     :summary (if (seq parts) (str/join "; " parts) "nothing")}))

(defn- preflight-findings
  "The preflight's refusals and verdict as findings, where no finding says
  it already."
  [findings {:keys [verdict refusals summary]}]
  (concat
   (for [{:keys [code detail]} refusals
         :when (not (has-code? findings code))]
     (error code (str "preflight: " detail)))
   (when (= :upgrade-needed verdict)
     [(info "schema_upgrade_pending" (str "startup upgrades the schema: " summary))])))

(defn- database-checks
  "Everything doctor checks against the database `ds`, after the `findings`
  so far: `[findings preflight]`."
  [ds {:keys [contexts] :as config} findings]
  (let [nothing-stored? (not (:e (db/query-one ds ["SELECT to_regclass('bounded_contexts') IS NOT NULL AS e"])))
        findings (cond-> findings
                   nothing-stored?
                   (push (info "not_checked" (str "no skilj instance has started on this database yet: nothing is"
                                                  " stored to compare with"))))
        reads (into {} (for [bc (keys contexts)] [bc (if nothing-stored? [[:new]] (read-context ds bc))]))
        states (update-vals reads first)
        findings (reduce push findings (sort-by :bounded-context (keep second (vals reads))))
        outdated (into {} (for [[bc [_ f]] reads :when (= "outdated_bounded_context" (:code f))] [bc (:message f)]))
        each (fn [findings kind k f]
               (reduce (fn [findings [bc d]]
                         (let [state (get states bc)]
                           (if (or (= :unreadable (first state)) (registry/shape-problem kind d))
                             findings
                             (reduce push findings (f bc d state findings)))))
                       findings
                       (declared contexts k)))
        findings (each findings :event-type :event-types
                       (fn [bc d state findings]
                         (type-findings ds config bc :event-type d state (get-in contexts [bc :blind-tags]) findings)))
        findings (each findings :command-type :command-types
                       (fn [bc d state findings]
                         (type-findings ds config bc :command-type d state (get-in contexts [bc :blind-tags]) findings)))
        findings (each findings :projection :projections
                       (fn [bc d state _] (projection-findings ds config bc d state)))
        findings (if nothing-stored? findings (reduce push findings (blind-tag-findings ds contexts states)))
        findings (if nothing-stored? findings (reduce push findings (stored-blind-tag-findings ds config)))
        findings (if nothing-stored? findings (reduce push findings (data-key-findings ds config)))
        findings (reduce push findings (command-warnings contexts (if nothing-stored? {} (stored-tag-keys ds contexts states))))
        report (preflight ds outdated (if nothing-stored? [] (contexts-to-patch ds config states)))]
    [(reduce push findings (preflight-findings findings report)) report]))

;; --- the report -----------------------------------------------------------------------

(defn doctor
  "Checks whether the application `config` declares - the config `start!`
  takes - will work, without starting anything or writing (§259): every
  problem as a finding, never just the first. Never throws: a database that
  can't be reached is a `database_error` finding.

  `options`: `:check-database?` (default true) whether to connect to the
  database `:database-url` (or `:datasource`) names. A URL or a map is
  connected to read only; a DataSource given as is is only read through. Returns `{:version
  :database (:checked or :not-checked) :findings [..] :preflight}`, each
  finding `{:severity :code :bounded-context :kind :name :fields :message
  :hint :guide}`, in the order found."
  ([config] (doctor config {}))
  ([{:keys [contexts database-url datasource] :as config} {:keys [check-database?] :or {check-database? true}}]
   (let [contexts (snapshots/attach contexts)
         config (assoc config :contexts contexts)
         findings (static-checks config check-database?)
         target (or datasource database-url)
         [database findings preflight]
         (cond
           (not check-database?)
           [:not-checked (reduce push findings (concat (command-warnings contexts {})
                                                       [(info "not_checked" "no database checked: nothing stored was compared")]))
            nil]

           (nil? target)
           [:not-checked (reduce push findings (concat (command-warnings contexts {})
                                                       [(info "not_checked" (str "no database to check: the config names"
                                                                                 " none, so nothing stored was compared"))]))
            nil]

           :else
           (let [[ds failure] (try [(db/datasource target {:read-only? true})]
                                   (catch Exception e [nil (or (some-> (.getCause e) ex-message) (ex-message e))]))]
             (if ds
               (try
                 (let [[findings preflight] (database-checks ds config findings)]
                   [:checked findings preflight])
                 (catch Exception e
                   [:not-checked (reduce push findings (concat [(database-error "could not read the database" e)]
                                                               (command-warnings contexts {})))
                    nil])
                 (finally (when-not (identical? ds datasource) (db/close-datasource ds))))
               [:not-checked (reduce push findings (concat [(error "database_error"
                                                                   (str "could not connect to the database: " failure))]
                                                           (command-warnings contexts {})))
                nil])))
         redact (if (string? database-url) #(mcp/redact-database-password % database-url) identity)]
     {:version report-version
      :database database
      :findings (mapv #(update % :message redact) findings)
      :preflight preflight})))

(defn has-errors?
  "Whether any finding is an error: what makes doctor exit 1."
  [report]
  (boolean (some #(= :error (:severity %)) (:findings report))))

(defn- finding-json [{:keys [severity code bounded-context kind name fields message hint guide]}]
  (array-map "severity" (clojure.core/name severity) "code" code "bounded_context" bounded-context
             "kind" kind "name" name "fields" fields "message" message "hint" hint "guide" guide))

(defn- preflight-json [{:keys [verdict refusals summary]}]
  (array-map "verdict" (str/replace (name verdict) "-" "_")
             "refusals" (mapv (fn [{:keys [code detail]}] (array-map "code" code "detail" detail)) refusals)
             "summary" summary))

(defn report-json
  "The report as JSON, laid out as skilj's `Report::to_json`: its fields in
  their order, two spaces per level."
  [{:keys [version database findings preflight]}]
  (json/write-pretty (array-map "version" version
                                "database" (str/replace (name database) "-" "_")
                                "findings" (mapv finding-json findings)
                                "preflight" (some-> preflight preflight-json))
                     ""))

(defn- finding-text [{:keys [severity code bounded-context kind name fields message hint guide]}]
  (let [place (cond-> [] bounded-context (conj bounded-context) (and kind name) (conj (str kind " " name)))]
    (str (clojure.core/name severity) "[" code "]"
         (when (seq place) (str " " (str/join ": " place)))
         (when (seq fields) (str " (" (str/join ", " fields) ")"))
         ": " message
         (when hint (str "\n  hint: " hint))
         (when guide (str "\n  guide: " guide)))))

(defn report-text
  "The report as text, as skilj's `Report` displays: a finding a line (and
  its hint and guide below), the preflight's verdict, and the counts."
  [{:keys [database findings preflight]}]
  (let [count-of (fn [s] (count (filter #(= s (:severity %)) findings)))]
    (str (apply str (map #(str (finding-text %) "\n") findings))
         (when-let [{:keys [verdict summary]} preflight]
           (str "preflight: " ({:up-to-date "UpToDate" :upgrade-needed "UpgradeNeeded" :refused "Refused"} verdict)
                ": " summary "\n"))
         "doctor: " (count-of :error) " error(s), " (count-of :warning) " warning(s), " (count-of :info)
         " note(s); database " (if (= :checked database) "checked" "not checked"))))

;; --- the command line ----------------------------------------------------------------

(def ^:private usage
  "usage: doctor [--format text|json] [--local]

Checks whether the application's declarations will work, before it starts,
and writes nothing (docs/architecture.md §259 in the skilj repository).

  DATABASE_URL set    checks that database; without it, the config's
                      :database-url
  --local             starts local mode's existing embedded Postgres, checks
                      its data and stops it again (stop the server first)
  neither             runs only the checks that need no database
  --format json       the report as JSON instead of text

Exits 1 when a finding is an error, 0 otherwise, and 2 for a usage error.")

(defn- usage-error [^Writer err problem]
  (.write err (str "doctor: " problem "\n\n" usage "\n"))
  (.flush err)
  2)

;; --- local mode, and interrupts while its server runs ---------------------------------

(defn- listen-for-interrupts!
  "Puts `[:interrupt]` on `queue` at each Ctrl-C or SIGTERM instead of ending
  the JVM; answers a function that puts back what listened before."
  [^LinkedBlockingQueue queue]
  (let [handler (reify sun.misc.SignalHandler
                  (handle [_ _] (.offer queue [:interrupt])))
        previous (doall (keep (fn [signal-name]
                                (try (let [signal (sun.misc.Signal. ^String signal-name)]
                                       [signal (sun.misc.Signal/handle signal handler)])
                                     (catch IllegalArgumentException _ nil)))
                              ["INT" "TERM"]))]
    (fn [] (doseq [[signal old] previous]
             (try (sun.misc.Signal/handle signal old) (catch Exception _ nil))))))

(defn- on-thread!
  "Runs `f` on a daemon thread of its own, which an interrupt doesn't cut
  short; puts `[tag {:value ..}]` or `[tag {:error ..}]` on `queue`."
  [^LinkedBlockingQueue queue tag f]
  (doto (Thread. ^Runnable (fn [] (.put queue [tag (try {:value (f)} (catch Throwable t {:error t}))])))
    (.setDaemon true)
    (.start)))

(defn- await-tag
  "Waits for `tag`'s result on `queue`, counting the interrupts that come
  first: `[result interrupts]`. `on-interrupt` is called with the count after
  each, and may answer `[::give-up status]` to stop waiting."
  [^LinkedBlockingQueue queue tag on-interrupt]
  (loop [interrupts 0]
    (let [[t v] (.take queue)]
      (if (= :interrupt t)
        (let [interrupts (inc interrupts)
              answer (on-interrupt interrupts)]
          (if (and (vector? answer) (= ::give-up (first answer)))
            [answer interrupts]
            (recur interrupts)))
        (if (= tag t) [v interrupts] (recur interrupts))))))

(defn- interrupted-by-now?
  "Whether an interrupt is on `queue`, or comes within a moment: one that came
  while the server was stopping."
  [^LinkedBlockingQueue queue]
  (loop [n 0]
    (if-let [[t] (.poll queue 10 TimeUnit/MILLISECONDS)]
      (or (= :interrupt t) (recur n))
      (if (< n 1) (recur (inc n)) false))))

(defn- interrupted-status
  "Says that the run was interrupted, whether the local Postgres it started
  was `stopped` (nil when there was none, `:stopped`, or the failure), and
  `notes`, what starting it reported; answers 130."
  [^Writer err stopped notes]
  (.write err (str "doctor: interrupted"
                   (cond (nil? stopped) ""
                         (= :stopped stopped) "; the local Postgres it started was stopped"
                         :else (str "; could not stop the local Postgres it started: " (ex-message stopped)))
                   "\n"))
  (doseq [note notes] (.write err (str (finding-text note) "\n")))
  (.flush err)
  130)

(defn- stop-local [pg]
  (when pg (try (local/shutdown! pg) :stopped (catch Exception e e))))

(defn- start-finding
  "What starting local mode's existing data reported, as a finding."
  [{:keys [value] failure :error} data-dir]
  (cond
    (and (nil? failure) (nil? value))
    (info "not_checked" (str "no local data at " data-dir " yet: nothing stored to check (the first server"
                             " start creates it)"))

    (nil? failure) nil

    :else
    (case (:skilj.local/error (ex-data failure))
      :no-database (info "not_checked" (str (ex-message failure) ": nothing stored to check"))
      :in-use (error "local_postgres_in_use" (ex-message failure))
      nil (error "local_postgres_failed" (str "starting local mode's Postgres failed: "
                                              (or (ex-message failure) (str failure))))
      (error "local_postgres_failed" (ex-message failure)))))

(defn- print-report [^Writer out format report]
  (.write out (str (if (= :json format) (report-json report) (report-text report)) "\n"))
  (.flush out)
  (if (has-errors? report) 1 0))

(defn- check-local
  "`doctor --local`: starts local mode's existing data (`skilj.local/start-existing!`),
  checks it and stops it again on every path. Ctrl-C and SIGTERM are listened
  for from the moment the start begins: the start is let finish, so a server
  it started is stopped, unless a second interrupt gives up on it; an
  interrupt while the checks run stops the server, and one while it stops
  lets it finish. An interrupted run exits 130."
  [config local-config ^Writer out ^Writer err format]
  (let [queue (LinkedBlockingQueue.)
        restore (listen-for-interrupts! queue)
        data-dir (:data-dir local-config)]
    (try
      (on-thread! queue :started #(local/start-existing! local-config))
      (let [[started interrupts]
            (await-tag queue :started
                       (fn [n] (when (> n 1)
                                 (.write err (str "doctor: interrupted twice while local mode's Postgres was starting on "
                                                  data-dir ": it may still be running\n"))
                                 (.flush err)
                                 [::give-up 130])))]
        (if (and (vector? started) (= ::give-up (first started)))
          (second started)
          (let [pg (:value started)
                extra (vec (keep identity [(start-finding started data-dir)]))]
            (if (pos? interrupts)
              (interrupted-status err (stop-local pg) extra)
              (let [config (cond-> (dissoc config :database-url :datasource)
                             pg (assoc :database-url (local/database-url pg)))
                    database? (some? pg)]
                (on-thread! queue :report #(doctor config {:check-database? database?}))
                (let [[checked interrupts] (await-tag queue :report (fn [_] [::give-up nil]))]
                  (if (pos? interrupts)
                    (interrupted-status err (stop-local pg) [])
                    (let [_ (when-let [e (:error checked)] (stop-local pg) (throw e))
                          report (:value checked)
                          [stopped interrupts] (if pg
                                                 (do (on-thread! queue :stopped #(stop-local pg))
                                                     (await-tag queue :stopped (fn [_] nil)))
                                                 [nil 0])
                          stopped (:value stopped)]
                      (if (or (pos? interrupts) (and pg (interrupted-by-now? queue)))
                        (interrupted-status err stopped [])
                        (let [extra (cond-> extra
                                      (and pg (not= :stopped stopped))
                                      (conj (error "local_postgres_failed"
                                                   (str "could not stop the local Postgres doctor started: "
                                                        (ex-message stopped)))))]
                          (print-report out format (update report :findings #(into extra %)))))))))))))
      (finally (restore)))))

(defn run
  "The front end of an application's `doctor` entry point (skilj's
  `skilj::doctor::run`): checks `config`'s application - the config
  `start!` takes - against the database `DATABASE_URL` names, or the
  config's `:database-url`, or with `--local` local mode's existing data
  (`skilj.local`, configured by its `SKILJ_LOCAL_*` variables), or without a
  database only what needs none, and prints the report. `args` may hold
  `--format text|json` (or `--format=json`), `--local` and `--help`.
  Answers the exit status: 1 when a finding is an error, 0 otherwise, 2 for
  a usage error, 130 when interrupted while local mode's server ran. The
  options replace the environment (`:env`, a function of a variable's
  name) and the writers the report and usage errors go to (`:out`, `:err`),
  for tests."
  ([args config] (run args config {}))
  ([args config {:keys [env out err]}]
   (let [env (or env #(System/getenv ^String %))
         ^Writer out (or out (OutputStreamWriter. System/out StandardCharsets/UTF_8))
         ^Writer err (or err (OutputStreamWriter. System/err StandardCharsets/UTF_8))
         parsed (loop [[arg & more] args opts {:format :text}]
                  (cond
                    (nil? arg) opts
                    (#{"-h" "--help"} arg) :help
                    (= "--local" arg) (recur more (assoc opts :local true))
                    (or (= "--format" arg) (str/starts-with? arg "--format="))
                    (let [[value more] (if (= "--format" arg) [(first more) (rest more)] [(subs arg 9) more])]
                      (case value
                        "text" (recur more (assoc opts :format :text))
                        "json" (recur more (assoc opts :format :json))
                        nil "--format needs text or json"
                        (str "unknown format " value)))
                    :else (str "unknown argument " arg)))]
     (cond
       (= :help parsed) (do (.write out (str usage "\n")) (.flush out) 0)
       (string? parsed) (usage-error err parsed)
       :else
       (let [{:keys [format local]} parsed
             url (not-empty (env "DATABASE_URL"))]
         (cond
           (and local url)
           (usage-error err "--local checks local mode's data; unset DATABASE_URL, or leave out --local")

           url
           (print-report out format (doctor (-> config (assoc :database-url url) (dissoc :datasource))))

           (and (not local) (or (:database-url config) (:datasource config)))
           (print-report out format (doctor config))

           :else
           ;; No database named: local mode's settings, which a server run
           ;; without one would start on, are checked too.
           (let [[local-config refused] (try [(local/config-from-env env)]
                                             (catch clojure.lang.ExceptionInfo e
                                               [nil (error "local_postgres_failed"
                                                           (str "local mode's settings: " (ex-message e)))]))]
             (if (and local local-config)
               (check-local config local-config out err format)
               (let [report (doctor (dissoc config :database-url :datasource) {:check-database? false})
                     extra (cond-> []
                             refused (conj refused)
                             (not local) (conj (info "not_checked"
                                                     (str "DATABASE_URL is not set: only the checks that need no"
                                                          " database ran; with the server stopped, `--local`"
                                                          " checks local mode's data"))))]
                 (print-report out format (update report :findings #(into extra %))))))))))))
